package graphql

import (
	"fmt"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
)

func TestPrepare(t *testing.T) {
	c := standard(t)
	for body, want := range map[string]string{
		`{"query": "{ shop(name: \"a\") { id } }"}`: "[]",
		`{"query": "{ shop { id } }"}`:              "[{body/query/1:3 breaks GraphQL's rule ProvidedRequiredArguments false}]",
		`[{"query": "{ search { __typename } }"}]`:  "[{body a batch of documents is not supported false}]",
		`{"query": "{ secret`:                       "[{body is not a GraphQL document false}]",
	} {
		_, _, problems := c.Prepare(&codec.Request{Method: "POST", Body: []byte(body)})
		if got := fmt.Sprint(problems); got != want {
			t.Errorf("%s: got %s, want %s", body, got, want)
		}
	}
}

func TestStoredObjects(t *testing.T) {
	c := newCodec(t, []byte("scalar Time\ntype Query { a: A }\nunion U = A | B\ntype A { n: Int, id: ID, at: Time, yes: Boolean, all: [ID!], u: U, us: [U] }\ntype B { s: String }\n"), op("Query.a", "A.u", "A.us"))
	for name, tc := range map[string]struct {
		object map[string]any
		want   string
	}{
		"its own field":        {map[string]any{"mine": 1}, "[]"},
		"one of a union":       {map[string]any{"u": map[string]any{"__typename": "B", "s": "x"}}, "[]"},
		"with another's field": {map[string]any{"us": []any{map[string]any{"__typename": "B", "id": "x"}}}, "[{res.field-undeclared /us/0/id is no field of B}]"},
		"of no such type":      {map[string]any{"u": map[string]any{"__typename": "C"}}, "[{res.body-invalid /u/__typename is no type that U can be}]"},
	} {
		if got := fmt.Sprint(c.CheckObject("A", tc.object, []string{"mine"})); got != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
	}
	for path, want := range map[string]bool{"id": true, "at": true, "n": false, "yes": false, "all": false, "all/[]": true, "all/id": false, "n/[]": false, "us/__typename": false, "us/[]": false, "u": false, "u/s": false, "none": false} {
		if got := c.IsText("A", strings.Split(path, "/")); got != want {
			t.Errorf("%s: got %v", path, got)
		}
	}
	for name, want := range map[string]bool{"A": true, "Query": false, "U": false, "Time": false, "None": false} {
		if c.HasSchema(name) != want {
			t.Errorf("%s: got %v", name, !want)
		}
	}
	if c.HasNull("None", "a") || c.HasNull("A", "none") || !c.HasNull("A", "n") {
		t.Error("what can be null is wrong")
	}
}
