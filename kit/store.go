package kit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Object is an object of the vendor, in the form that its API has it. A number that comes from the store is a
// json.Number, whose text is as it was written: a float64 does not hold every id of 64 bits.
type Object = map[string]any

// schemas knows those of one specification.
type schemas interface {
	HasSchema(ref string) bool
	CheckObject(ref string, object map[string]any, own []string) []codec.Finding
	IsText(ref string, path []string) bool
}

// asMessage knows schemas that are messages of protobuf.
type asMessage interface {
	AsRead(ref string, object map[string]any) map[string]any
	LeavesOut(ref string, object map[string]any) []string
}

// store has the resources of an emulator. The objects themselves are in a state, which never changes: a
// transaction works on a copy.
type store struct {
	resources map[string]contract.Resource
	schemas   map[string]schemas // by resource, the ones that have its schema
}

func newStore(resources []contract.Resource, specs []schemas) (*store, error) {
	s := &store{resources: map[string]contract.Resource{}, schemas: map[string]schemas{}}
	for _, r := range resources {
		if r.Schema == "" {
			s.resources[r.Name], s.schemas[r.Name] = r, free{}
			continue
		}
		i := slices.IndexFunc(specs, func(l schemas) bool { return l.HasSchema(r.Schema) })
		if i < 0 {
			return nil, fmt.Errorf("the resource %s: no specification has the schema %s among what the scope reaches", r.Name, r.Schema)
		}
		s.resources[r.Name], s.schemas[r.Name] = r, specs[i]
	}
	return s, nil
}

// free is for a resource without a schema: a parent that no answer has. Nothing says what is in it.
type free struct{}

func (free) HasSchema(string) bool                                        { return true }
func (free) CheckObject(string, map[string]any, []string) []codec.Finding { return nil }
func (free) IsText(string, []string) bool                                 { return false }

type state map[string]*collection // by resource

type collection struct {
	keys    []string // in the order they came
	entries map[string]entry
}

type entry struct {
	parent string // the parent's key
	parts  string // what its own fields give to the key, told apart
	object Object
}

// Tx is the store as one request sees it. Its changes are kept when the handler returns no error.
type Tx struct {
	store   *store
	state   state
	touched map[string]bool // the collections that are copies already
	last    string          // the key of what was put last
}

func (s *store) begin(st state) *Tx {
	own := state{}
	maps.Copy(own, st)
	return &Tx{store: s, state: own, touched: map[string]bool{}}
}

// Get finds an object by its key. A child's key has its parent's before it. The object is a copy.
func (t *Tx) Get(resource, key string) (Object, bool) {
	c := t.state[resource]
	if c == nil {
		return nil, false
	}
	e, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	return clone(e.object), true
}

// List gives the objects of a resource in the order they came, of one parent when parent is not empty.
func (t *Tx) List(resource, parent string) []Object {
	out := []Object{}
	if c := t.state[resource]; c != nil {
		for _, key := range c.keys {
			if e := c.entries[key]; parent == "" || e.parent == parent {
				out = append(out, clone(e.object))
			}
		}
	}
	return out
}

// InvalidObjectError is an object that does not fit its schema or its place.
type InvalidObjectError struct{ At, Rule string }

func (e *InvalidObjectError) Error() string { return strings.TrimPrefix(e.At+": "+e.Rule, ": ") }

// Put adds an object, or replaces the one that has its key. parent is the key of the object that it
// belongs to, and empty for a resource without a parent. An object that does not fit its schema is
// refused here, so that a mistake shows where it is made and not in a later answer.
func (t *Tx) Put(resource, parent string, object Object) error {
	_, err := t.put(resource, parent, object)
	return err
}

// put gives the key too.
func (t *Tx) put(resource, parent string, object Object) (key string, err error) {
	r, ok := t.store.resources[resource]
	if !ok {
		return "", &InvalidObjectError{Rule: "there is no resource " + resource}
	}
	object, err = plain(object)
	if err != nil {
		return "", err
	}
	if broken := t.store.schemas[resource].CheckObject(r.Schema, object, r.Own); len(broken) > 0 {
		return "", &InvalidObjectError{At: strings.ReplaceAll(strings.TrimPrefix(broken[0].At, "/"), "/", "."), Rule: broken[0].Rule}
	}
	form, isMessage := t.store.schemas[resource].(asMessage)
	if isMessage {
		object = form.AsRead(r.Schema, object)
	}
	switch {
	case r.Parent == "" && parent != "":
		return "", &InvalidObjectError{Rule: resource + " has no parent"}
	case r.Parent != "" && parent == "":
		return "", &InvalidObjectError{Rule: resource + " needs the key of its " + r.Parent}
	}
	if parent != "" {
		if _, ok := t.Get(r.Parent, parent); !ok {
			return "", &InvalidObjectError{Rule: "there is no " + r.Parent + " " + parent}
		}
	}
	key, parts, err := keyOf(r, parent, object, isMessage)
	if err != nil {
		return "", err
	}
	c := t.own(resource)
	old, there := c.entries[key]
	switch {
	case !there:
		c.keys = append(c.keys, key)
	case old.parent != parent || old.parts != parts: // a/b and c, and a and b/c
		return "", &InvalidObjectError{Rule: "the key " + key + " is another " + resource + "'s, whose fields have the / in another place"}
	}
	c.entries[key], t.last = entry{parent, parts, object}, key
	return key, nil
}

// Delete takes an object away, with everything that belongs to it.
func (t *Tx) Delete(resource, key string) bool {
	if _, ok := t.Get(resource, key); !ok {
		return false
	}
	c := t.own(resource)
	delete(c.entries, key)
	c.keys = slices.DeleteFunc(c.keys, func(k string) bool { return k == key })
	for name, r := range t.store.resources {
		if r.Parent != resource || t.state[name] == nil {
			continue
		}
		for _, child := range slices.Clone(t.state[name].keys) {
			if t.state[name].entries[child].parent == key {
				t.Delete(name, child)
			}
		}
	}
	return true
}

// own gives a collection that this transaction may change.
func (t *Tx) own(resource string) *collection {
	if !t.touched[resource] {
		c := &collection{entries: map[string]entry{}}
		if old := t.state[resource]; old != nil {
			c = &collection{keys: slices.Clone(old.keys), entries: maps.Clone(old.entries)}
		}
		t.state[resource], t.touched[resource] = c, true
	}
	return t.state[resource]
}

// Public is an object without the fields that are the emulator's own. A handler answers with it.
func (t *Tx) Public(resource string, object Object) Object {
	out := maps.Clone(object)
	for _, name := range t.store.resources[resource].Own {
		delete(out, name)
	}
	return out
}

// keyOf gives the key of an object, and beside it the parts that come from the object, each in quotes. The names of what
// APIs with messages have are whole, such as depots/north/crates/c-1: one that begins with the key of the parent is the key.
func keyOf(r contract.Resource, parent string, object Object, whole bool) (key, own string, err error) {
	var parts []string
	if parent != "" {
		parts = append(parts, parent)
	}
	for _, name := range r.Key {
		var part string
		switch v := object[name].(type) {
		case string:
			part = v
		case json.Number:
			if integer.MatchString(v.String()) {
				part, _, _ = strings.Cut(v.String(), ".")
			}
		}
		if whole && parent != "" && strings.HasPrefix(part, parent+"/") {
			parts = nil
		}
		if part == "" {
			return "", "", &InvalidObjectError{At: name, Rule: "is a part of the key, and must be a text or a whole number"}
		}
		parts, own = append(parts, part), own+strconv.Quote(part)
	}
	return strings.Join(parts, "/"), own, nil
}

var integer = regexp.MustCompile(`^-?[0-9]+(\.0+)?$`)

// plain is an object as JSON has it, so that what a handler builds in Go and what a scenario holds are
// the same. It is a copy.
func plain(object Object) (Object, error) {
	data, err := json.Marshal(object)
	if err != nil {
		return nil, errors.New("the object has no JSON form")
	}
	out, _ := readJSON(data).(Object)
	if out == nil {
		return nil, errors.New("the object has no JSON form")
	}
	return out, nil
}

// readJSON gives a JSON value, with its numbers as they were written; nil when it is none.
func readJSON(data []byte) (v any) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return nil
	}
	return v
}

func clone(object Object) Object { return cloneValue(object).(Object) }

func cloneValue(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for name, e := range v {
			out[name] = cloneValue(e)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = cloneValue(e)
		}
		return out
	}
	return v
}
