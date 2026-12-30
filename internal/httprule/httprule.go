// Package httprule reads the path templates of google.api.http, such as /v1/{parent=projects/*}/assets:search.
package httprule

import (
	"cmp"
	"errors"
	"net/url"
	"slices"
	"strings"
)

const (
	one  = "*"  // one segment
	rest = "**" // all that are left
)

// Template is a path with its variables.
type Template struct {
	segments []string // literals, one or rest; rest is the last one
	verb     string   // what follows the last :
	vars     []variable
}

// variable is a field of the request, and the segments that hold it.
type variable struct {
	name     string
	from, to int
}

// Parse reads a template.
func Parse(text string) (*Template, error) {
	t := &Template{}
	left, ok := strings.CutPrefix(text, "/")
	if !ok {
		return nil, errors.New("must start with /")
	}
	if i := strings.LastIndexByte(left, ':'); i > strings.LastIndexAny(left, "/}") || i > 0 && left[i-1] == '}' {
		if left, t.verb = left[:i], left[i+1:]; !literal(t.verb) {
			return nil, errors.New("has a verb that cannot be read")
		}
	}
	for {
		var part string
		if strings.HasPrefix(left, "{") {
			end := strings.IndexByte(left, '}')
			if end < 0 {
				return nil, errors.New("has a { without its }")
			}
			name, pattern, given := strings.Cut(left[1:end], "=")
			if !given {
				pattern = one
			}
			if !fieldPath(name) || slices.ContainsFunc(t.vars, func(v variable) bool { return v.name == name }) {
				return nil, errors.New("has a variable that is no field, or one twice")
			}
			from := len(t.segments)
			t.segments = append(t.segments, strings.Split(pattern, "/")...)
			t.vars = append(t.vars, variable{name, from, len(t.segments)})
			part, left = "", left[end+1:]
		} else {
			part, left, ok = strings.Cut(left, "/")
			t.segments = append(t.segments, part)
			if !ok {
				break
			}
			continue
		}
		if left == "" {
			break
		}
		if left, ok = strings.CutPrefix(left, "/"); !ok {
			return nil, errors.New("has something behind a } that is no /")
		}
	}
	for i, s := range t.segments {
		if s == rest && i < len(t.segments)-1 {
			return nil, errors.New("has a ** that is not at the end")
		}
		if s != one && s != rest && !literal(s) {
			return nil, errors.New("has a segment that cannot be read")
		}
	}
	return t, nil
}

func literal(s string) bool { return s != "" && !strings.ContainsAny(s, "{}*=:/?#% ") }

func fieldPath(s string) bool {
	for name := range strings.SplitSeq(s, ".") {
		if name == "" || strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
			return false
		}
	}
	return true
}

// Match reads an escaped path. The values of the variables are not escaped, but for a / in a segment of one that has
// several, which would look like the end of it.
func (t *Template) Match(path string) (vars map[string]string, ok bool) {
	path, ok = strings.CutPrefix(path, "/")
	if !ok {
		return nil, false
	}
	if t.verb != "" {
		if path, ok = strings.CutSuffix(path, ":"+t.verb); !ok {
			return nil, false
		}
	}
	parts := strings.Split(path, "/")
	last := len(t.segments) - 1
	open := t.segments[last] == rest
	if len(parts) != len(t.segments) && (!open || len(parts) < last) {
		return nil, false
	}
	for i, s := range t.segments {
		if s == rest {
			break
		}
		plain, err := url.PathUnescape(parts[i])
		if err != nil || plain == "" || s != one && s != plain {
			return nil, false
		}
	}
	vars = map[string]string{}
	for _, v := range t.vars {
		to := v.to
		if open && to == len(t.segments) {
			to = len(parts)
		}
		values := slices.Clone(parts[min(v.from, to):to])
		for i, p := range values {
			plain, err := url.PathUnescape(p)
			if err != nil {
				return nil, false
			}
			if v.to-v.from > 1 || t.segments[v.from] == rest {
				plain = strings.ReplaceAll(plain, "/", "%2F")
			}
			values[i] = plain
		}
		vars[v.name] = strings.Join(values, "/")
	}
	return vars, true
}

// Variables are the fields of the request that the path holds.
func (t *Template) Variables() []string {
	var out []string
	for _, v := range t.vars {
		out = append(out, v.name)
	}
	return out
}

// Takes tells whether the path can hold a value of one of its variables. One that has a single segment can hold any: a / in it
// is escaped.
func (t *Template) Takes(name, value string) bool {
	for _, v := range t.vars {
		if v.name != name {
			continue
		}
		pattern, parts := t.segments[v.from:v.to], strings.Split(value, "/")
		if len(pattern) == 1 && pattern[0] != rest {
			return pattern[0] == one || pattern[0] == value
		}
		for i, s := range pattern {
			switch {
			case s == rest:
				return true
			case i >= len(parts) || parts[i] == "" || s != one && s != parts[i]:
				return false
			}
		}
		return len(parts) == len(pattern)
	}
	return false
}

// Compare puts the more specific one of two templates first. When one of them takes every path of the other, that is the
// other one: it has more literals, or it has as many and no **, or it has more segments before its **.
func (t *Template) Compare(o *Template) int {
	literals := func(t *Template) int {
		n := min(len(t.verb), 1)
		for _, s := range t.segments {
			if s != one && s != rest {
				n++
			}
		}
		return n
	}
	open := func(t *Template) int { return strings.Count(t.segments[len(t.segments)-1], rest) }
	return cmp.Or(cmp.Compare(literals(o), literals(t)), cmp.Compare(open(t), open(o)), cmp.Compare(len(o.segments), len(t.segments)))
}

// Within tells whether the other template takes every path that this one takes, so that this one is the more specific.
func (t *Template) Within(o *Template) bool {
	mine := t.segments
	switch {
	case t.verb == o.verb:
	case o.verb != "":
		return false
	case mine[len(mine)-1] != rest: // the last * of the other takes the verb too
		mine = append(slices.Clone(mine[:len(mine)-1]), one)
	}
	for i := 0; ; i++ {
		switch {
		case i < len(o.segments) && o.segments[i] == rest:
			return true
		case i == len(o.segments) || i == len(mine):
			return len(o.segments) == len(mine)
		case o.segments[i] != one && o.segments[i] != mine[i] || mine[i] == rest:
			return false
		}
	}
}

// Overlaps tells whether there is a path that both templates take.
func (t *Template) Overlaps(o *Template) bool {
	if t.verb != o.verb {
		// Without a verb a * takes the last segment of the other with its verb.
		without, with := t, o
		if t.verb != "" {
			without, with = o, t
		}
		if last := without.segments[len(without.segments)-1]; without.verb != "" || last != one && last != rest {
			return false
		}
		if with = (&Template{segments: slices.Clone(with.segments)}); with.segments[len(with.segments)-1] != rest {
			with.segments[len(with.segments)-1] = one
		}
		return with.meets(without)
	}
	return t.meets(o)
}

func (t *Template) meets(o *Template) bool {
	for i := 0; ; i++ {
		aEnds, bEnds := i == len(t.segments), i == len(o.segments)
		switch {
		case aEnds && bEnds:
			return true
		case !aEnds && t.segments[i] == rest || !bEnds && o.segments[i] == rest:
			return true
		case aEnds || bEnds:
			return false
		case t.segments[i] != one && o.segments[i] != one && t.segments[i] != o.segments[i]:
			return false
		}
	}
}
