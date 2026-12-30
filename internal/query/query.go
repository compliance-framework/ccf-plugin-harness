// Package query reads what a client asks of a GraphQL API: the document, the operation in it that is meant, and
// the values of its variables and arguments. The codec judges with it and the kit answers with it, so the two
// cannot take a request for different things.
package query

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
)

// maxTokens is how long a document may be, and maxCalls how many a batch may have. A query that a person or a
// library writes has a few hundred tokens. The parser itself limits how deep one nests.
const (
	maxTokens = 10_000
	maxCalls  = 50
)

// Call is one query or mutation with its variables.
type Call struct {
	Document  *ast.QueryDocument
	Operation *ast.OperationDefinition // the one that is meant
	Variables map[string]any           // as they were sent; nil when there are none
	Problems  []Problem                // of the request's envelope
	fragments map[string]*ast.FragmentDefinition
}

// Problem is one thing wrong. At is a place in the request, and Rule never holds a value.
type Problem struct {
	At, Rule string
	Variable bool // it is of a variable, and not of the document or its envelope
}

// UnreadError says why a request cannot be read. It is one of a few texts and holds nothing of the request.
type UnreadError struct{ why string }

func (e *UnreadError) Error() string { return e.why }

var (
	errNoCall    = &UnreadError{"its body holds no GraphQL document, or does not say which operation of it is meant"}
	errPersisted = &UnreadError{"its body has the hash of a persisted query and no document, and a persisted query is not supported"}
	errLong      = &UnreadError{fmt.Sprintf("its document has more than %d tokens, and the harness reads no longer one", maxTokens)}
	errMark      = &UnreadError{"its body begins with a byte order mark, and JSON has none"}
)

// Read reads the body of a request. A list is a batch. What cannot be read, or does not tell which operation is
// meant, is an UnreadError.
func Read(body []byte) (calls []*Call, batch bool, err error) {
	body = bytes.TrimSpace(body)
	if !bytes.HasPrefix(body, []byte("[")) {
		call, err := read(body)
		if err != nil {
			return nil, false, err
		}
		return []*Call{call}, false, nil
	}
	var list []json.RawMessage
	if json.Unmarshal(body, &list) != nil || len(list) == 0 || len(list) > maxCalls {
		return nil, true, errNoCall
	}
	for _, one := range list {
		call, err := read(one)
		if err != nil {
			return nil, true, err
		}
		calls = append(calls, call)
	}
	return calls, true, nil
}

func read(body []byte) (*Call, error) {
	if bytes.HasPrefix(body, []byte("\ufeff")) {
		return nil, errMark
	}
	v, err := decode(body)
	envelope, ok := v.(map[string]any)
	if err != nil || !ok {
		return nil, errNoCall
	}
	extensions, _ := envelope["extensions"].(map[string]any)
	persisted := extensions["persistedQuery"] != nil
	text, ok := envelope["query"].(string)
	if !ok && persisted {
		return nil, errPersisted
	}
	if !ok {
		return nil, errNoCall
	}
	call := &Call{fragments: map[string]*ast.FragmentDefinition{}}
	if call.Document, err = parser.ParseQueryWithTokenLimit(&ast.Source{Name: "query", Input: text}, maxTokens); err != nil {
		if strings.Contains(err.Error(), "token limit") {
			return nil, errLong
		}
		return nil, errNoCall // the parser's text can hold a value
	}
	name, isText := envelope["operationName"].(string)
	if !isText && envelope["operationName"] != nil {
		return nil, errNoCall
	}
	operations := call.Document.Operations
	switch {
	case name != "":
		call.Operation = operations.ForName(name)
	case len(operations) == 1:
		call.Operation = operations[0]
	}
	if call.Operation == nil {
		return nil, errNoCall
	}
	for _, f := range call.Document.Fragments {
		call.fragments[f.Name] = f
	}
	var isObject bool
	if call.Variables, isObject = envelope["variables"].(map[string]any); !isObject && envelope["variables"] != nil {
		call.Problems = append(call.Problems, Problem{At: "body/variables", Rule: "is not an object", Variable: true})
	}
	if persisted {
		call.Problems = append(call.Problems, Problem{At: "body/extensions/persistedQuery", Rule: "a persisted query is not supported"})
	}
	return call, nil
}

func decode(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) { // More says no before a bracket that closes nothing
		return nil, errNoCall
	}
	return v, nil
}

// Fragment finds a fragment by its name; nil when the document has none.
func (c *Call) Fragment(name string) *ast.FragmentDefinition { return c.fragments[name] }

// Fields are the fields of an answer that have one name in it. The document can ask for one in several places,
// and what these select counts together.
type Fields struct {
	Key  string // the alias, or the name
	Name string
	All  []*ast.Field // at least one
}

// Collect lists what selection sets ask of an object, in the order of the answer. is tells whether the object has
// a type or stands for it. The variables are those that Coerce gave.
func (c *Call) Collect(sets []ast.SelectionSet, is func(typeName string) bool, variables map[string]any) []*Fields {
	var out []*Fields
	visited := map[string]bool{}
	var collect func(ast.SelectionSet)
	collect = func(set ast.SelectionSet) {
		for _, s := range set {
			switch s := s.(type) {
			case *ast.Field:
				if Skipped(s.Directives, variables) {
					continue
				}
				i := slices.IndexFunc(out, func(f *Fields) bool { return f.Key == s.Alias })
				if i < 0 {
					out = append(out, &Fields{Key: s.Alias, Name: s.Name})
					i = len(out) - 1
				}
				out[i].All = append(out[i].All, s)
			case *ast.InlineFragment:
				if !Skipped(s.Directives, variables) && (s.TypeCondition == "" || is(s.TypeCondition)) {
					collect(s.SelectionSet)
				}
			case *ast.FragmentSpread:
				f := c.fragments[s.Name]
				if f == nil || visited[s.Name] || Skipped(s.Directives, variables) {
					continue
				}
				visited[s.Name] = true
				if is(f.TypeCondition) {
					collect(f.SelectionSet)
				}
			}
		}
	}
	for _, set := range sets {
		collect(set)
	}
	return out
}

// Sets are what the fields select below them.
func (f *Fields) Sets() []ast.SelectionSet {
	var out []ast.SelectionSet
	for _, one := range f.All {
		out = append(out, one.SelectionSet)
	}
	return out
}

// Skipped obeys @skip and @include.
func Skipped(list ast.DirectiveList, variables map[string]any) bool {
	is := func(name string, want bool) bool {
		d := list.ForName(name)
		if d == nil || d.Arguments.ForName("if") == nil {
			return false
		}
		v, _ := plain(d.Arguments.ForName("if").Value, variables)
		return v == want
	}
	return is("skip", true) || is("include", false)
}

// Given tells whether an argument has a value that is not null and not an empty text, before anything is known to be
// valid.
func (c *Call) Given(v *ast.Value) bool {
	value, given := c.Value(v)
	return given && value != nil && value != ""
}

// Value gives the value of an argument as JSON would hold it, before anything is known to be valid. given is false for a
// variable that has none, and no default either.
func (c *Call) Value(v *ast.Value) (value any, given bool) {
	if v.Kind != ast.Variable {
		return plain(v, c.Variables)
	}
	if value, given = c.Variables[v.Raw]; !given {
		if d := c.Operation.VariableDefinitions.ForName(v.Raw); d != nil && d.DefaultValue != nil {
			return plain(d.DefaultValue, nil)
		}
	}
	return value, given
}
