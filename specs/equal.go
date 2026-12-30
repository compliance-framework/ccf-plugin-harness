package specs

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The comparison of two documents. Whether two schemas mean the same is worked out once and for all of them
// together: each schema gets a class, first by what it says itself, and then by the classes of those that it
// refers to, until no class falls apart any more. Two schemas of one class are equal, also when they hold
// themselves. The work grows with the size of the documents, and not with the number of ways through them.

// vertex is a schema as its classes are worked out, or something under a keyword that nobody here knows.
type vertex struct {
	own    string            // what it says itself, in one form for what can be written in two
	limits map[string]string // the parts of own about the value itself, by keyword
	edges  []edge
	groups [][]*vertex // the branches of every oneOf and anyOf, whose order says nothing
	class  int
}

type edge struct {
	label string
	to    *vertex
}

// comparison compares parts of two documents.
type comparison struct {
	a, b     *openAPI
	vertices []*vertex
	known    map[string]*vertex // by document and place
	stale    bool               // there are vertices without a class
	spent    *budget
}

// pair is two schemas of the two documents, by what they say.
type pair [2]string

func newComparison(a, b *openAPI) *comparison {
	return &comparison{a: a, b: b, known: map[string]*vertex{}, spent: &budget{}}
}

// maxVertices is far above the largest document. Schemas that are merged with themselves in ever new ways can
// have no end, and an answer about them would be a guess.
const maxVertices = 250_000

func (c *comparison) vertex(d *openAPI, at string) (v *vertex, isNew bool, err error) {
	side := "a "
	if d == c.b {
		side = "b "
	}
	if v := c.known[side+at]; v != nil {
		return v, false, nil
	}
	if len(c.vertices) >= maxVertices {
		return nil, false, errors.New("its schemas refer to each other in too many ways to be compared")
	}
	if err := c.spent.step(1); err != nil {
		return nil, false, err
	}
	v = &vertex{limits: map[string]string{}}
	c.known[side+at], c.stale = v, true
	c.vertices = append(c.vertices, v)
	return v, true, nil
}

// schema gives the vertex of a schema, and makes those that it refers to.
func (c *comparison) schema(d *openAPI, of conj) (*vertex, error) {
	s, err := d.expand(of)
	if err != nil {
		return nil, err
	}
	v, isNew, err := c.vertex(d, "schema "+s.id)
	if err != nil || !isNew {
		return v, err
	}
	var own strings.Builder
	for _, key := range slices.Sorted(maps.Keys(s.limits)) {
		before := len(v.edges)
		texts := make([]string, len(s.limits[key]))
		for i, value := range s.limits[key] {
			if texts[i], err = c.canonical(d, v, key, value); err != nil {
				return nil, err
			}
		}
		if len(v.edges) == before { // several parts of an allOf can say one thing, in any order
			slices.Sort(texts)
			texts = slices.Compact(texts)
		}
		v.limits[key] = strings.Join(texts, "&")
		fmt.Fprintf(&own, "%q=%s;", key, v.limits[key])
	}
	fmt.Fprintf(&own, "closed=%v;required=%q;", s.closed, slices.Sorted(maps.Keys(s.required)))
	for _, group := range []struct {
		label string
		all   map[string]conj
	}{{"field/", s.fields}, {"name/", s.names}, {"part/", s.parts}, {"", map[string]conj{"items": s.items, "values": s.values}}} {
		for _, name := range slices.Sorted(maps.Keys(group.all)) {
			if group.all[name] == nil {
				continue
			}
			to, err := c.schema(d, group.all[name])
			if err != nil {
				return nil, err
			}
			v.edges = append(v.edges, edge{group.label + name, to})
		}
	}
	for _, choice := range s.choices {
		var branches []*vertex
		for _, branch := range choice.branches {
			to, err := c.schema(d, branch)
			if err != nil {
				return nil, err
			}
			branches = append(branches, to)
		}
		own.WriteString(choice.keyword + ";")
		v.groups = append(v.groups, branches)
	}
	v.own = own.String()
	return v, nil
}

// canonical writes a value under a keyword in one form. A reference in it becomes an edge, because the same
// text can name something that changed.
func (c *comparison) canonical(d *openAPI, v *vertex, key string, value any) (string, error) {
	switch value := value.(type) {
	case map[string]any:
		to, isRef, err := d.follow(place{node: value})
		if err != nil {
			return "", err
		}
		if isRef {
			target, isNew, err := c.vertex(d, "raw "+to.pointer)
			if err != nil {
				return "", err
			}
			if isNew {
				if target.own, err = c.canonical(d, target, "", to.node); err != nil {
					return "", err
				}
			}
			v.edges = append(v.edges, edge{"limit/" + strconv.Itoa(len(v.edges)), target})
			return "a reference", nil
		}
		var out strings.Builder
		for _, name := range slices.Sorted(maps.Keys(value)) {
			if isWords(name) {
				continue
			}
			text, err := c.canonical(d, v, name, value[name])
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&out, "%q:%s,", name, text)
		}
		return "{" + out.String() + "}", nil
	case []any:
		out := make([]string, len(value))
		for i := range value {
			var err error
			if out[i], err = c.canonical(d, v, "", value[i]); err != nil {
				return "", err
			}
		}
		if key == "enum" { // a set
			slices.Sort(out)
			out = slices.Compact(out)
		}
		return "[" + strings.Join(out, ",") + "]", nil
	}
	return scalar(value), nil
}

var plainNumber = regexp.MustCompile(`^-?[0-9]{1,40}(\.[0-9]{1,40})?([eE][+-]?[0-9]{1,2})?$`)

// scalar writes a value so that 10 and 10.0 are one, and 1 and "1" are two.
func scalar(value any) string {
	n, ok := value.(json.Number)
	if !ok {
		return fmt.Sprintf("%T %q", value, fmt.Sprint(value))
	}
	if plainNumber.MatchString(n.String()) { // the others would take much room
		if r, ok := new(big.Rat).SetString(n.String()); ok {
			return "number " + r.RatString()
		}
	}
	return "number " + n.String()
}

// classify gives every vertex its class.
func (c *comparison) classify() error {
	if !c.stale {
		return nil
	}
	c.stale = false
	count := 0
	next := make([]int, len(c.vertices))
	for round := 0; ; round++ {
		if err := c.spent.step(1 + len(c.vertices)/30); err != nil { // a small part of the work that makes one
			return err
		}
		classes := map[string]int{}
		var sign strings.Builder
		for i, v := range c.vertices {
			sign.Reset()
			if round == 0 {
				sign.WriteString(v.own)
			} else {
				sign.WriteString(strconv.Itoa(v.class))
			}
			for _, e := range v.edges {
				fmt.Fprintf(&sign, "|%s", e.label)
				if round > 0 {
					fmt.Fprintf(&sign, "=%d", e.to.class)
				}
			}
			for _, group := range v.groups {
				of := make([]int, len(group))
				if round > 0 {
					for j, to := range group {
						of[j] = to.class
					}
					slices.Sort(of)
				}
				fmt.Fprintf(&sign, "|%v", of)
			}
			class, ok := classes[sign.String()]
			if !ok {
				class = len(classes)
				classes[sign.String()] = class
			}
			next[i] = class
		}
		for i, v := range c.vertices {
			v.class = next[i]
		}
		if len(classes) == count { // no class fell apart
			return nil
		}
		count = len(classes)
	}
}

// equal tells whether two schemas mean the same.
func (c *comparison) equal(x, y conj) (bool, error) {
	v, w, err := c.both(x, y)
	if err != nil {
		return false, err
	}
	if err := c.classify(); err != nil {
		return false, err
	}
	return v.class == w.class, nil
}

func (c *comparison) both(x, y conj) (v, w *vertex, err error) {
	if v, err = c.schema(c.a, x); err == nil {
		w, err = c.schema(c.b, y)
	}
	return v, w, err
}

// sameEdges compares what two vertices have behind the edges of some kinds.
func sameEdges(v, w *vertex, kinds ...string) bool {
	of := func(v *vertex) []edge {
		return slices.DeleteFunc(slices.Clone(v.edges), func(e edge) bool {
			return !slices.ContainsFunc(kinds, func(k string) bool { return strings.HasPrefix(e.label, k) })
		})
	}
	return slices.EqualFunc(of(v), of(w), func(x, y edge) bool { return x.label == y.label && x.to.class == y.to.class })
}

// unmatched leaves out the branches that both have, wherever they stand.
func (c *comparison) unmatched(before, after []conj) (was, is []conj, err error) {
	is = slices.Clone(after)
	for _, b := range before {
		found := -1
		for i, a := range is {
			same, err := c.equal(b, a)
			if err != nil {
				return nil, nil, err
			}
			if same {
				found = i
				break
			}
		}
		if found >= 0 {
			is = slices.Delete(is, found, found+1)
		} else {
			was = append(was, b)
		}
	}
	return was, is, nil
}
