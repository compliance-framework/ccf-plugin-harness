package openapi

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

// Every value that is called valid has to pass the codec's own check, and every other one has to fail it.
func TestParamsAgreeWithTheChecks(t *testing.T) {
	reference, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	tried := map[string]int{}
	for _, f := range []*contract.Folder{folder(t), reference} {
		c := newCodec(t, f)
		for _, op := range f.Scope.Operations {
			base := map[string]any{"X-Version": 2.0}
			for _, p := range c.Params(op.ID) {
				if p.Required {
					base[p.Name] = firstOf(p)
				}
			}
			for _, p := range c.Params(op.ID) {
				try := func(value any) []codec.Finding {
					params := map[string]any{p.Name: value}
					for name, v := range base {
						if name != p.Name && (name != "X-Version" || op.ID == "things/search") {
							params[name] = v
						}
					}
					req, err := c.Build(op.ID, params)
					if err != nil {
						t.Fatal(err)
					}
					m := c.Identify(req)
					if m.Op != op.ID {
						t.Fatalf("%s: %s is %+v", op.ID, req.Path, m)
					}
					return slices.DeleteFunc(c.CheckRequest(req, m), func(f codec.Finding) bool { return !strings.HasPrefix(f.Kind, "req.param") })
				}
				for _, value := range p.Valid {
					if got := try(value); len(got) != 0 {
						t.Errorf("%s: %s=%v is not valid: %v", op.ID, p.Name, value, got)
					}
					tried["valid"]++
				}
				for _, value := range p.Invalid {
					if got := try(value); len(got) != 1 || got[0].Kind != contract.ReqParamInvalid || got[0].At != p.In+"/"+p.Name {
						t.Errorf("%s: %s=%v is not invalid: %v", op.ID, p.Name, value, got)
					}
					tried["invalid"]++
				}
			}
		}
	}
	if tried["valid"] < 15 || tried["invalid"] < 10 {
		t.Errorf("tried %v values", tried)
	}
}

// firstOf is the first valid value of a parameter, or another text.
func firstOf(p Param) any {
	if len(p.Valid) > 0 {
		return p.Valid[0]
	}
	return "a"
}

func TestBuild(t *testing.T) {
	c := newCodec(t, folder(t, "{ name: tags, in: query,", "{ name: tags, in: query, explode: false,", "{ name: id, in: path,", "{ name: id, x-multi-segment: true, in: path,"))
	for _, tc := range []struct {
		op     string
		params map[string]any
		want   string // method, path, query and body, or the error
	}{
		{"things/list", map[string]any{"per_page": 2.0, "state": "a b"}, "GET /things?per_page=2&state=a+b "},
		{"things/list", map[string]any{"tags": []any{"a", "b,c"}}, "GET /things?tags=a%2Cb%2Cc "},
		{"things/get", map[string]any{"id": "a/b c"}, "GET /things/a/b%20c? "},
		{"things/get", nil, "things/get: the parameter id has no value"},
		{"things/create", map[string]any{"name": "x", "labels": map[string]any{}}, `POST /things? {"labels":{},"name":"x"}`},
		{"things/search", map[string]any{"q": "x", "X-Version": 2.0}, "GET /things/search?q=x "},
		{"things/list", map[string]any{"name": "x"}, "things/list has no parameter name and no body"},
		{"things/delete", nil, "things/delete is not in the scope"},
	} {
		req, err := c.Build(tc.op, tc.params)
		got := ""
		if err != nil {
			got = err.Error()
		} else {
			got = req.Method + " " + req.Path + "?" + req.RawQuery + " " + string(req.Body)
		}
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.op, got, tc.want)
		}
		if err == nil && tc.op == "things/search" && req.Header.Get("X-Version") != "2" {
			t.Errorf("the header is %v", req.Header)
		}
	}
}

// Limits that are easy to miss: what is called valid has to fit, and there has to be something.
func TestValuesOfOddSchemas(t *testing.T) {
	for text, want := range map[string][]any{
		`{"type": "integer", "minimum": 0, "exclusiveMinimum": true}`:                             {1.0},
		`{"type": "integer", "maximum": 5, "exclusiveMaximum": true, "minimum": 2}`:               {2.0, 4.0},
		`{"type": "integer", "exclusiveMinimum": 3}`:                                              {4.0},
		`{"type": "integer", "minimum": 0.5}`:                                                     {1.0},
		`{"type": "integer", "minimum": 1, "multipleOf": 5}`:                                      {5.0},
		`{"type": "integer", "maximum": -3}`:                                                      {-3.0},
		`{"type": "integer", "default": 1.5}`:                                                     nil,
		`{"type": "integer", "default": 7}`:                                                       {7.0},
		`{"type": "integer"}`:                                                                     nil, // it can be an id
		`{"type": "integer", "minimum": 0, "maximum": 9223372036854775807}`:                       {0.0},
		`{"type": "string"}`:                                                                      nil,
		`{"type": "string", "minLength": 3}`:                                                      nil,
		`{"type": "array", "items": {"type": "string"}}`:                                          nil,
		`{"type": "string", "default": "x"}`:                                                      {"x"},
		`{"type": "number", "minimum": 0.5}`:                                                      {0.5},
		`{"type": "string", "nullable": true, "enum": ["a", null]}`:                               {"a"},
		`{"type": "string", "enum": ["a", "long"], "maxLength": 2}`:                               {"a"},
		`{"type": "string", "default": "x", "minLength": 3}`:                                      nil,
		`{"type": "array", "items": {"type": "string", "enum": ["a", "b"]}, "minItems": 2}`:       nil,
		`{"type": "array", "items": {"type": "integer", "minimum": 0, "exclusiveMinimum": true}}`: {[]any{1.0}},
	} {
		var s openapi3.Schema
		if err := json.Unmarshal([]byte(text), &s); err != nil {
			t.Fatal(err)
		}
		valid, invalid := values(&s)
		if !reflect.DeepEqual(valid, want) && len(valid)+len(want) > 0 {
			t.Errorf("%s: %v, want %v", text, valid, want)
		}
		for _, v := range invalid {
			if s.VisitJSON(v) == nil {
				t.Errorf("%s: %v is not invalid", text, v)
			}
		}
	}
}

func TestUntried(t *testing.T) {
	c := newCodec(t, folder(t, "schema: { type: string, format: date-time } }", "schema: { type: string, format: uuid } }\n        - { name: X-Extra, in: header, schema: { type: string } }\n        - { name: word, in: query, schema: { type: string } }"))
	if got, want := c.Untried("things/list"), []string{"header/X-Extra", "query/approvers", "query/page", "query/reviewers", "query/since", "query/tags", "query/teams", "query/word"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := c.Untried("things/create"); !slices.Contains(got, "body") {
		t.Errorf("got %q for an operation with a body", got)
	}
}

// A value fits its schema, and is refused once it stands in an address. It is not tried as a right one, and a wrong
// one that is taken there not as a wrong one.
func TestValuesAsAnAddressHasThem(t *testing.T) {
	for schema, want := range map[string]string{
		`{ type: array, items: { type: string, default: "" } }`:                      "[] []",
		`{ type: string, default: "" }`:                                              "[] []",
		`{ type: string, default: a }`:                                               "[a] []",
		`{ type: array, items: { type: string, enum: [a, "", b] } }`:                 "[[a] [b]] [[not-a-value]]",
		`{ type: array, items: { type: integer, minimum: 2 } }`:                      "[[2]] [[not-a-value] [1]]",
		`{ oneOf: [{ type: string, default: "x" }, { type: integer, default: 5 }] }`: "[] []",
	} {
		c := newCodec(t, folder(t, "- { name: limit", "- { name: tried, in: query, schema: "+schema+" }\n        - { name: limit"))
		found := false
		for _, op := range []string{"things/list", "things/search"} {
			for _, p := range c.Params(op) {
				if p.Name == "tried" {
					if found = true; fmt.Sprint(p.Valid, " ", p.Invalid) != want {
						t.Errorf("%s: got %v %v, want %s", schema, p.Valid, p.Invalid, want)
					}
				}
			}
		}
		if !found {
			t.Fatalf("%s: no operation has it", schema)
		}
	}
}

func TestMisfit(t *testing.T) {
	for _, tc := range []struct {
		schema string
		value  any
		want   string
	}{
		{"{ type: string, minLength: 32 }", "acc-1", "id needs at least 32 characters"}, {"{ type: string, maxLength: 3 }", "acc-1", "id can have 3 characters"}, {"{ type: integer, minimum: 5 }", 1, "id is at least 5"},
		{"{ type: integer, maximum: 5 }", 9, "id is at most 5"}, {"{ type: string, enum: [a, b] }", "c", "id is one of [a b]"}, {`{ type: string, pattern: "^a" }`, "b", "id has to fit ^a"}, {"{ type: integer }", "b", "id is of the type integer"},
		{"{ type: string, format: uuid }", "b", "id breaks the rule format"}, {"{ type: string }", "acc-1", ""},
	} {
		c := newCodec(t, folder(t, `name: id, in: path, required: true, schema: { type: string, pattern: "^[a-z/]+$" }`, "name: id, in: path, required: true, schema: "+tc.schema))
		if got := strings.Join(c.Misfit("things/get", map[string]any{"id": tc.value}), "; "); got != tc.want {
			t.Errorf("%s with %v: got %q, want %q", tc.schema, tc.value, got, tc.want)
		}
	}
	if got := newCodec(t, folder(t)).Misfit("things/get", nil); got != nil {
		t.Errorf("without a value: %v", got)
	}
}
