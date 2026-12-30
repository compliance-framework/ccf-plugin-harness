package specs

import (
	"encoding/json"
	"math/big"
	"slices"
	"strings"
)

// Whether a schema takes everything that another took. That cannot be told of every pair, and then the answer
// is no: a change that nobody can judge counts as one that breaks somebody.

// maxPairs is when the question is given up.
const maxPairs = 50_000

// inclusion works on one question. It starts with every pair that it comes across as true and strikes out
// what does not hold, until nothing changes, so that schemas can hold themselves.
type inclusion struct {
	*comparison
	holds   map[pair]bool
	schemas map[pair][2]conj
	asked   map[pair][]pair // which pairs have to be looked at again when one is struck out
	todo    []pair
	now     pair
}

func (c *comparison) takes(before, after conj) (bool, error) {
	i := c.inclusion()
	return i.settle(func() (bool, error) { return i.need(before, after) })
}

func (c *comparison) inclusion() *inclusion {
	return &inclusion{comparison: c, holds: map[pair]bool{}, schemas: map[pair][2]conj{}, asked: map[pair][]pair{}}
}

// settle asks a question, works on the pairs that it needs, and asks it again.
func (i *inclusion) settle(ask func() (bool, error)) (bool, error) {
	if ok, err := ask(); !ok || err != nil {
		return false, err
	}
	for len(i.todo) > 0 {
		i.now = i.todo[0]
		i.todo = i.todo[1:]
		if !i.holds[i.now] {
			continue
		}
		if err := i.spent.step(1); err != nil {
			return false, err
		}
		if len(i.holds) > maxPairs {
			return false, nil
		}
		ok, err := i.look(i.schemas[i.now][0], i.schemas[i.now][1])
		if err != nil {
			return false, err
		}
		if !ok {
			i.holds[i.now] = false
			i.todo = append(i.todo, i.asked[i.now]...)
		}
	}
	return ask()
}

// need gives what is known of a pair so far.
func (i *inclusion) need(x, y conj) (bool, error) {
	p, err := i.a.expand(x)
	if err != nil {
		return false, err
	}
	q, err := i.b.expand(y)
	if err != nil {
		return false, err
	}
	k := pair{p.id, q.id}
	if _, there := i.holds[k]; !there {
		i.holds[k], i.schemas[k] = true, [2]conj{x, y}
		i.todo = append(i.todo, k)
	}
	i.asked[k] = append(i.asked[k], i.now)
	return i.holds[k], nil
}

// all needs every pair.
func (i *inclusion) all(pairs ...[2]conj) (bool, error) {
	for _, p := range pairs {
		if ok, err := i.need(p[0], p[1]); !ok || err != nil {
			return false, err
		}
	}
	return true, nil
}

func (i *inclusion) look(x, y conj) (bool, error) {
	if same, err := i.equal(x, y); same || err != nil {
		return same, err
	}
	p, err := i.a.expand(x)
	if err != nil {
		return false, err
	}
	q, err := i.b.expand(y)
	if err != nil {
		return false, err
	}
	if q.id == "" || p.limits["false"] != nil {
		return true, nil // the one says nothing any more, or nothing fitted the other
	}
	v, w, err := i.both(x, y)
	if err != nil {
		return false, err
	}
	if !p.ownTakes(q, v, w) {
		return false, nil
	}
	var pairs [][2]conj
	for name, field := range q.fields {
		switch {
		case p.fields[name] != nil:
			pairs = append(pairs, [2]conj{p.fields[name], field})
		case p.values != nil:
			pairs = append(pairs, [2]conj{p.values, field})
		case !p.closed: // it could have been anything
			return false, nil
		}
	}
	for name, field := range p.fields {
		if q.fields[name] == nil {
			if q.closed {
				return false, nil
			}
			if q.values != nil {
				pairs = append(pairs, [2]conj{field, q.values})
			}
		}
	}
	if q.items != nil {
		if p.items == nil {
			return false, nil
		}
		pairs = append(pairs, [2]conj{p.items, q.items})
	}
	if q.values != nil && !p.closed {
		if p.values == nil {
			return false, nil
		}
		pairs = append(pairs, [2]conj{p.values, q.values})
	}
	if ok, err := i.all(pairs...); !ok || err != nil {
		return false, err
	}
	return i.choices(x, p, q)
}

// ownTakes compares what two schemas say of the value itself, of required fields and of closed objects.
func (p *outline) ownTakes(q *outline, v, w *vertex) bool {
	switch {
	case q.closed && !p.closed, len(q.parts) > 0 && !sameEdges(v, w, "part/"), q.closed && len(p.parts) != len(q.parts), len(q.names) > 0 && !sameEdges(v, w, "name/"):
		return false
	case p.takesNull() && !q.takesNull():
		return false
	}
	for name := range q.required {
		if !p.required[name] {
			return false
		}
	}
	for key, limits := range q.limits {
		if key == "nullable" {
			continue // it allows more, and takes nothing away
		}
		was := p.limits[key]
		if len(was) == 0 {
			return false // a new limit
		}
		if v.limits[key] == w.limits[key] && sameEdges(v, w, "limit/") {
			continue
		}
		if len(was) != 1 || len(limits) != 1 || !looser(key, was[0], limits[0]) { // several at once are not taken apart
			return false
		}
	}
	for key := range p.limits { // one that is gone
		if q.limits[key] == nil && !slices.Contains([]string{
			"type", "nullable", "enum", "const", "format", "pattern", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength", "maxLength",
			"minItems", "maxItems", "uniqueItems", "minProperties", "maxProperties", "readOnly",
		}, key) {
			return false
		}
	}
	return true
}

func (s *outline) takesNull() bool { return s.limits["nullable"] != nil || s.allows("null") }

// choices wants for every oneOf and anyOf of q that what p took fits a branch.
func (i *inclusion) choices(whole conj, p, q *outline) (bool, error) {
	for _, side := range []struct {
		d *openAPI
		s *outline
	}{{i.a, p}, {i.b, q}} {
		if hollow, err := side.d.hollow(side.s, map[*outline]bool{}); hollow || err != nil {
			return false, err
		}
	}
	for n, to := range q.choices {
		from := []conj{whole}
		if n < len(p.choices) { // whatever fitted p fitted one of its branches
			from = p.choices[n].branches
			if p.choices[n].keyword == to.keyword {
				was, is, err := i.unmatched(from, to.branches)
				if err != nil {
					return false, err
				}
				if len(was)+len(is) == 0 {
					continue
				}
			}
		}
		if apart, err := i.apart(to); !apart || err != nil {
			return false, err
		}
		for _, branch := range from {
			if ok, err := i.any(branch, to.branches); !ok || err != nil {
				return false, err
			}
		}
	}
	return true, nil
}

// hollow tells whether a schema is a choice of itself, with nothing in between. Such a schema says nothing that
// a value could be held against.
func (d *openAPI) hollow(s *outline, above map[*outline]bool) (bool, error) {
	if open, seen := above[s]; seen {
		return open, nil
	}
	above[s] = true
	defer func() { above[s] = false }()
	for _, c := range s.choices {
		for _, branch := range c.branches {
			to, err := d.expand(branch)
			if err != nil {
				return false, err
			}
			if hollow, err := d.hollow(to, above); hollow || err != nil {
				return hollow, err
			}
		}
	}
	return false, nil
}

func (i *inclusion) any(x conj, branches []conj) (bool, error) {
	found := false
	for _, branch := range branches { // each is asked for, because one that holds now can be struck out
		ok, err := i.need(x, branch)
		if err != nil {
			return false, err
		}
		found = found || ok
	}
	return found, nil
}

// apart tells whether no value fits two branches of a oneOf, which such a value would break. It is sure only
// when the types differ, and for objects when a field that all of them require has other values in each. For
// an anyOf it does not matter.
func (i *inclusion) apart(c choice) (bool, error) {
	if c.keyword != "oneOf" || len(c.branches) < 2 {
		return true, nil
	}
	seen := map[string]bool{}
	var objects []*outline
	for _, branch := range c.branches {
		s, err := i.b.expand(branch)
		if err != nil {
			return false, err
		}
		if len(s.limits["type"]) == 0 {
			return false, nil
		}
		list, _ := s.limits["type"][0].([]any)
		for _, t := range list {
			name, _ := t.(string)
			if name == "integer" {
				name = "number"
			}
			if name == "object" {
				objects = append(objects, s)
			} else if seen[name] {
				return false, nil
			}
			seen[name] = true
		}
	}
	if len(objects) < 2 {
		return true, nil
	}
	for name := range objects[0].required {
		if ok, err := i.tellsApart(objects, name); ok || err != nil {
			return ok, err
		}
	}
	return false, nil
}

// tellsApart tells whether objects of these schemas all have a field, and never with one value in two of them.
func (i *inclusion) tellsApart(objects []*outline, name string) (bool, error) {
	seen := map[string]bool{}
	for _, o := range objects {
		if !o.required[name] || o.fields[name] == nil {
			return false, nil
		}
		field, err := i.b.expand(o.fields[name])
		if err != nil {
			return false, err
		}
		values := field.limits["const"]
		if enum := field.limits["enum"]; len(enum) > 0 {
			values, _ = enum[0].([]any)
		}
		if field.limits["nullable"] != nil || len(field.limits["type"]) > 0 && field.allows("null") {
			values = append(slices.Clone(values), nil)
		}
		if len(field.limits["const"])+len(field.limits["enum"]) == 0 {
			return false, nil
		}
		for _, text := range distinct(values) {
			if text == "" || seen[text] {
				return false, nil
			}
			seen[text] = true
		}
	}
	return true, nil
}

// distinct gives each of some values once, in one form; empty for one that is a list or an object.
func distinct(values []any) []string {
	var out []string
	for _, v := range values {
		text := ""
		if _, isList := v.([]any); !isList && object(v) == nil {
			text = scalar(v)
		}
		out = append(out, text)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func subset(x, y any) bool {
	some, _ := x.([]any)
	all, _ := y.([]any)
	return !slices.ContainsFunc(some, func(v any) bool { return !slices.ContainsFunc(all, func(w any) bool { return scalar(v) == scalar(w) }) })
}

func looser(key string, was, is any) bool {
	number := func(v any) (*big.Float, bool) { // an id can be a limit, and a float64 does not hold every one
		n, ok := v.(json.Number)
		if !ok {
			return nil, false
		}
		f, _, err := big.ParseFloat(n.String(), 10, 256, big.ToNearestEven)
		return f, err == nil
	}
	f, ok := number(was)
	g, ok2 := number(is)
	switch {
	case key == "enum":
		return subset(was, is)
	case key == "type":
		all, _ := is.([]any)
		some, _ := was.([]any)
		return !slices.ContainsFunc(some, func(t any) bool {
			fits := slices.Contains(all, t) || t == "integer" && slices.Contains(all, any("number"))
			return !fits
		})
	case !ok || !ok2:
		return false
	case strings.HasPrefix(key, "min") || key == "exclusiveMinimum":
		return g.Cmp(f) <= 0
	case strings.HasPrefix(key, "max") || key == "exclusiveMaximum":
		return g.Cmp(f) >= 0
	}
	return false
}
