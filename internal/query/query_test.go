package query

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/validator"
)

var schema = func() *ast.Schema {
	s, err := validator.LoadSchema(validator.Prelude, &ast.Source{Input: `
type Query { a(i: Int = 1, f: Float, id: ID, e: E, l: [Int!], n: [[Int]], in: In, one: One, s: Scalar, loop: Loop): Query, b: Int }
enum E { X Y }
scalar Scalar
input In { must: Int!, may: String = "d", more: In }
input One @oneOf { x: Int, y: Int }
input Loop { again: Loop, n: Int = 5 }
`})
	if err != nil {
		panic(err)
	}
	return s
}()

func call(t *testing.T, document, variables string) *Call {
	t.Helper()
	body, err := json.Marshal(map[string]any{"query": document, "variables": json.RawMessage(variables)})
	if err != nil {
		t.Fatal(err)
	}
	calls, _, err := Read(body)
	if err != nil {
		t.Fatal(err)
	}
	return calls[0]
}

func TestCoerceAndArguments(t *testing.T) {
	for name, tc := range map[string]struct{ kind, value, want string }{
		"an Int":                    {"Int", `5`, `5`},
		"an Int that is text":       {"Int", `"5"`, "is not a value of Int"},
		"an Int with a fraction":    {"Int", `5.0`, "is not a value of Int"},
		"an Int with an exponent":   {"Int", `5e1`, "is not a value of Int"},
		"an Int that is too large":  {"Int", `2147483648`, "is not a value of Int"},
		"the smallest Int":          {"Int", `-2147483648`, `-2147483648`},
		"a Float keeps its digits":  {"Float", `0.12345678901234567890123`, `0.12345678901234567890123`},
		"a Float that is whole":     {"Float", `5`, `5`},
		"a Float that is text":      {"Float", `"5"`, "is not a value of Float"},
		"an ID that is a number":    {"ID", `123456789012345678901234567890`, `"123456789012345678901234567890"`},
		"an ID with a fraction":     {"ID", `1.5`, "is not a value of ID"},
		"a Boolean":                 {"Boolean", `true`, `true`},
		"a Boolean that is a text":  {"Boolean", `"true"`, "is not a value of Boolean"},
		"a String that is a number": {"String", `1`, "is not a value of String"},
		"an enum":                   {"E", `"X"`, `"X"`},
		"an enum in other letters":  {"E", `"x"`, "is not a value of E"},
		"a scalar of the vendor":    {"Scalar", `{"any": [1.50]}`, `{"any":[1.50]}`},
		"a list":                    {"[Int!]", `[1, 2]`, `[1,2]`},
		"a list with null":          {"[Int!]", `[1, null]`, "must not be null"},
		"a single value":            {"[Int!]", `1`, `[1]`},
		"a single value, twice":     {"[[Int]]", `1`, `[[1]]`},
		"null":                      {"Int", `null`, `null`},
		"an object":                 {"In", `{"must": 1}`, `{"may":"d","must":1}`},
		"an object with null":       {"In", `{"must": 1, "may": null}`, `{"may":null,"must":1}`},
		"an object that lacks one":  {"In", `{"more": {"must": 1}}`, "is missing"},
		"an object with another":    {"In", `{"must": 1, "x": 1}`, "is not a field of In"},
		"an object that is none":    {"In", `5`, "is not a value of In"},
		"one of two":                {"One", `{"x": 1}`, `{"x":1}`},
		"both of two":               {"One", `{"x": 1, "y": 1}`, "must have exactly one field"},
		"none of two":               {"One", `{}`, "must have exactly one field"},
		"one that is null":          {"One", `{"x": null}`, "must have exactly one field"},
		"too deep":                  {"Loop", strings.Repeat(`{"again":`, 200) + "{}" + strings.Repeat("}", 200), "nests too deep"},
	} {
		c := call(t, "query($v: "+tc.kind+") { b }", `{"v": `+tc.value+`}`)
		got, problems := c.Coerce(schema)
		data, err := json.Marshal(got["v"])
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if len(problems) > 0 {
			text = problems[0].Rule
		}
		if text != tc.want {
			t.Errorf("%s: got %s, want %s", name, text, tc.want)
		}
	}
	for name, tc := range map[string]struct{ field, variables, want string }{
		"defaults":                          {"a", `{}`, `{"i":1}`},
		"null in the place of a default":    {"a(i: null)", `{}`, `{"i":null}`},
		"a variable without a value":        {"a(i: $i)", `{}`, `{"i":1}`},
		"a variable that is null":           {"a(i: $i)", `{"i": null}`, `{"i":null}`},
		"a variable in a list":              {"a(l: [1, $i])", `{"i": 2}`, `{"i":1,"l":[1,2]}`},
		"none in a list":                    {"a(n: [1, $i])", `{}`, `{"i":1,"n":[[1],null]}`},
		"a variable in an object":           {"a(in: { must: $i, may: $s })", `{"i": 2}`, `{"i":1,"in":{"may":"d","must":2}}`},
		"every kind of literal":             {`a(f: 1.50, id: 7, e: Y, s: { a: "x", b: true, c: [E] })`, `{}`, `{"e":"Y","f":1.50,"i":1,"id":"7","s":{"a":"x","b":true,"c":["E"]}}`},
		"an object that lacks one":          {"a(in: { may: $s })", `{"s": "x"}`, "is missing"},
		"a number that is out of range":     {"a(l: [3000000000])", `{}`, "is not a value of Int"},
		"a default that is of its own type": {"a(loop: { again: {} })", `{}`, `{"i":1,"loop":{"again":{"n":5},"n":5}}`},
	} {
		c := call(t, "query($i: Int, $s: String) { "+tc.field+" { b } }", tc.variables)
		variables, problems := c.Coerce(schema)
		field := c.Operation.SelectionSet[0].(*ast.Field)
		got, more := Arguments(schema, schema.Query.Fields.ForName("a"), field, variables)
		data, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if problems = append(problems, more...); len(problems) > 0 {
			text = problems[0].Rule
		}
		if text != tc.want {
			t.Errorf("%s: got %s, want %s", name, text, tc.want)
		}
	}
}

func TestWhatCannotBeRead(t *testing.T) {
	const none, long = "its body holds no GraphQL document", "its document has more than 10000 tokens"
	for name, tc := range map[string]struct{ body, want string }{
		"nothing":                   {``, none},
		"no JSON":                   {`{ b }`, none},
		"no document":               {`{"query": 5}`, none},
		"a syntax error":            {`{"query": "{ hunter2(: 5) }"}`, none},
		"something behind it":       {`{"query": "{ b }"} {"query": "{ b }"}`, none},
		"a brace behind it":         {`{"query": "{ b }"}}`, none},
		"a bracket behind it":       {`{"query": "{ b }"}]`, none},
		"a name that nobody has":    {`{"query": "query A { b }", "operationName": "hunter2"}`, none},
		"a persisted query":         {`{"extensions": {"persistedQuery": {"version": 1, "sha256Hash": "hunter2"}}}`, "its body has the hash of a persisted query"},
		"the same in a batch":       {`[{"query": "{ b }"}, {"extensions": {"persistedQuery": {"version": 1, "sha256Hash": "hunter2"}}}]`, "its body has the hash of a persisted query"},
		"a long document":           {`{"query": "{ ` + strings.Repeat("b ", 10_000) + `}"}`, long},
		"a mark before it":          {"\ufeff" + `{"query": "{ b }"}`, "its body begins with a byte order mark"},
		"an empty batch":            {`[]`, none},
		"a document that is right":  {" " + `{"query": "{ b }"}` + "\n", ""},
		"a persisted one, in whole": {`{"query": "{ b }", "extensions": {"persistedQuery": {"version": 1}}}`, ""},
	} {
		_, _, err := Read([]byte(tc.body))
		got := ""
		if unread, ok := errors.AsType[*UnreadError](err); ok {
			got = unread.Error()
		}
		if !strings.HasPrefix(got, tc.want) || (err == nil) != (tc.want == "") || strings.Contains(got, "hunter2") {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
}

func TestCollect(t *testing.T) {
	const fragments = " fragment F on Shop { f x: g } fragment G on Other { g } fragment L on Shop { ...L l }"
	for name, tc := range map[string]struct{ selection, want string }{
		"in the order of the document": {"b a c", "b a c"},
		"aliases":                      {"x: a y: a", "x=a y=a"},
		"the same twice":               {"a b a", "a*2 b"},
		"fragments":                    {"a ...F b", "a f x=g b"},
		"the same with a fragment":     {"x: g ...F ...F", "x=g*2 f"},
		"another type":                 {"a ...G ... on Other { b } ... on Shop { c } ... { d }", "a c d"},
		"a fragment in itself":         {"...L", "l"},
		"skipped":                      {"a @skip(if: true) b @skip(if: false) ... @skip(if: true) { c } ...F @skip(if: $yes)", "b"},
		"included":                     {"a @include(if: true) b @include(if: $no) ... @include(if: false) { c } ...F @include(if: $no)", "a"},
		"skipped and included":         {"a @include(if: true) @skip(if: true) b @include(if: false) @skip(if: false)", ""},
		"a fragment that is missing":   {"a ...N", "a"},
	} {
		c := call(t, "query { "+tc.selection+" }"+fragments, `{}`)
		var got []string
		for _, f := range c.Collect([]ast.SelectionSet{c.Operation.SelectionSet}, func(name string) bool { return name == "Shop" }, map[string]any{"yes": true, "no": false}) {
			text := f.Key
			if f.Name != f.Key {
				text += "=" + f.Name
			}
			if len(f.All) > 1 {
				text += fmt.Sprintf("*%d", len(f.All))
			}
			got = append(got, text)
		}
		if s := strings.Join(got, " "); s != tc.want {
			t.Errorf("%s: got %s, want %s", name, s, tc.want)
		}
	}
}
