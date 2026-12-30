// Package openapi is the codec of REST APIs with JSON that an OpenAPI 3 document describes.
package openapi

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// router finds the operation of a method and a path. It is a tree with a level for each segment of a
// path. In a level a literal comes before a segment with parameters, among those the one with the
// longest text before its first parameter, and a parameter that can hold a slash comes last.
type router struct{ root node }

type node struct {
	literals map[string]*node
	patterns []edge
	multi    []edge
	leaves   map[string]leaf // by method, with a slash behind it for a path that ends with one
}

type edge struct {
	segment segment
	to      *node
}

type leaf struct{ id string }

// segment is one step of a template, such as {org} or {base}...{head}: texts and parameters in turn.
// texts has one entry more than names, and the first and the last can be empty.
type segment struct {
	template string
	texts    []string
	names    []string
}

func parseSegment(template string) (segment, error) {
	s := segment{template: template}
	rest := template
	for {
		text, after, found := strings.Cut(rest, "{")
		s.texts = append(s.texts, text)
		if !found {
			return s, nil
		}
		name, after, closed := strings.Cut(after, "}")
		if !closed || name == "" {
			return s, fmt.Errorf("the segment %s is not well formed", template)
		}
		if len(s.names) > 0 && text == "" {
			return s, fmt.Errorf("the segment %s has two parameters with nothing between them", template)
		}
		s.names = append(s.names, name)
		rest = after
	}
}

func newRouter(operations []contract.IndexOperation) (*router, error) {
	r := &router{}
	for _, op := range operations {
		at := &r.root
		for _, template := range segments(op.Path) {
			s, err := parseSegment(template)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", op.ID, err)
			}
			switch {
			case len(s.names) == 0:
				if at.literals == nil {
					at.literals = map[string]*node{}
				}
				if at.literals[template] == nil {
					at.literals[template] = &node{}
				}
				at = at.literals[template]
			case slices.Contains(op.MultiSegment, s.names[0]):
				if len(s.names) > 1 || template != "{"+s.names[0]+"}" {
					return nil, fmt.Errorf("%s: %s can hold a slash, and has something beside it in its segment", op.ID, s.names[0])
				}
				at = child(&at.multi, s)
			default:
				at = child(&at.patterns, s)
			}
		}
		if at.leaves == nil {
			at.leaves = map[string]leaf{}
		}
		method := op.Method + slashAtEnd(op.Path)
		if other, taken := at.leaves[method]; taken {
			return nil, fmt.Errorf("%s and %s have the same method and path", other.id, op.ID)
		}
		at.leaves[method] = leaf{op.ID}
	}
	return r, nil
}

// child is the node behind a segment. Two templates that differ in the names of their parameters only
// have a node each, because the operations below them name their parameters differently.
func child(edges *[]edge, s segment) *node {
	i := slices.IndexFunc(*edges, func(e edge) bool { return e.segment.template == s.template })
	if i >= 0 {
		return (*edges)[i].to
	}
	to := &node{}
	*edges = append(*edges, edge{s, to})
	slices.SortStableFunc(*edges, func(a, b edge) int {
		return cmp.Or(
			-cmp.Compare(len(a.segment.texts[0]), len(b.segment.texts[0])),
			-cmp.Compare(len(strings.Join(a.segment.texts, "")), len(strings.Join(b.segment.texts, ""))),
			cmp.Compare(a.segment.template, b.segment.template),
		)
	})
	return to
}

// slashAtEnd is the slash at the end of a path that has one. The root has none.
func slashAtEnd(path string) string {
	if len(path) > 1 && strings.HasSuffix(path, "/") {
		return "/"
	}
	return ""
}

// segments splits a path, without a slash at its end.
func segments(path string) []string {
	path = strings.TrimSuffix(strings.TrimPrefix(path, "/"), "/")
	if path == "" {
		return nil
	}
	return strings.Split(path, "/")
}

// find gives the operation of an escaped path with its parameters. When a template has the path and not
// the method, the next template that has both is taken. A template that differs only in the slash at its end is found when
// no other one is, and checkSlash tells of it.
func (r *router) find(method, escapedPath string) (id string, params map[string]string, ok bool) {
	parts := segments(escapedPath)
	for i, p := range parts {
		text, err := url.PathUnescape(p)
		if err != nil {
			return "", nil, false
		}
		parts[i] = text
	}
	end := slashAtEnd(escapedPath)
	for _, slash := range []string{end, map[string]string{"": "/", "/": ""}[end]} {
		params = map[string]string{}
		if id, ok = r.root.find(method+slash, parts, params); ok {
			return id, params, true
		}
	}
	return "", nil, false
}

func (n *node) find(method string, parts []string, params map[string]string) (string, bool) {
	if len(parts) == 0 {
		l, ok := n.leaves[method]
		return l.id, ok
	}
	if to := n.literals[parts[0]]; to != nil {
		if id, ok := to.find(method, parts[1:], params); ok {
			return id, true
		}
	}
	for _, e := range n.patterns {
		values, ok := e.segment.match(parts[0])
		if !ok {
			continue
		}
		if id, ok := e.to.find(method, parts[1:], params); ok {
			for i, name := range e.segment.names {
				params[name] = values[i]
			}
			return id, true
		}
	}
	for _, e := range n.multi {
		for end := 1; end <= len(parts); end++ { // as little as it can, so that a text after it is found
			value := strings.Join(parts[:end], "/")
			if value == "" {
				continue
			}
			if id, ok := e.to.find(method, parts[end:], params); ok {
				params[e.segment.names[0]] = value
				return id, true
			}
		}
	}
	return "", false
}

// match takes the parameters out of one segment. A parameter is never empty, and one takes as little as
// it can when a text follows it.
func (s segment) match(part string) ([]string, bool) {
	rest, ok := strings.CutPrefix(part, s.texts[0])
	if !ok {
		return nil, false
	}
	values := make([]string, len(s.names))
	for i := range s.names {
		next := s.texts[i+1]
		if i == len(s.names)-1 { // the last one takes all that is left
			value, ok := strings.CutSuffix(rest, next)
			if !ok || value == "" {
				return nil, false
			}
			values[i] = value
			break
		}
		if rest == "" {
			return nil, false
		}
		at := strings.Index(rest[1:], next)
		if at < 0 {
			return nil, false
		}
		values[i], rest = rest[:at+1], rest[at+1+len(next):]
	}
	return values, true
}
