package openapi

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

func TestCheckObject(t *testing.T) {
	c := newCodec(t, folder(t))
	const thing = "#/components/schemas/thing"
	for _, tc := range []struct {
		schema string
		object map[string]any
		want   string
	}{
		{thing, map[string]any{"name": "a", "role": "x"}, ""},
		{thing, map[string]any{"name": "a", "rule": "x"}, "res.field-undeclared /rule is not declared"},
		{thing, map[string]any{"role": "x"}, "res.body-invalid /name required"},
		{"#/components/schemas/none", nil, "res.body-invalid body the subset does not have the schema"},
	} {
		if got := text(c.CheckObject(tc.schema, tc.object, []string{"role"})); got != tc.want {
			t.Errorf("%v: got %q, want %q", tc.object, got, tc.want)
		}
	}
	if !c.HasSchema(thing) || c.HasSchema("thing") {
		t.Error("HasSchema is wrong")
	}
}

func TestIsText(t *testing.T) {
	c := newCodec(t, folder(t))
	for _, tc := range []struct {
		path []string
		want bool
	}{
		{[]string{"name"}, true}, {[]string{"id"}, false}, {[]string{"owner", "login"}, true}, {[]string{"parent", "parent", "id"}, false},
		{[]string{"labels", "any", "login"}, true}, {[]string{"other"}, false}, {nil, false},
	} {
		if got := c.IsText("#/components/schemas/thing", tc.path); got != tc.want {
			t.Errorf("%v: got %v", tc.path, got)
		}
	}
}

func TestDeclaresAndPaging(t *testing.T) {
	f, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	c := newCodec(t, f)
	for status, want := range map[int]bool{200: true, 404: true, 401: true, 409: false, 503: false} {
		if got := c.Declares("orgs/get", status); got != want {
			t.Errorf("orgs/get declares %d: %v", status, got)
		}
	}
	if c.Declares("orgs/list-webhooks", 200) {
		t.Error("an operation outside the scope declares a status")
	}
	if got := c.Errors("orgs/list-members"); !slices.Equal(got, []int{422}) {
		t.Errorf("the errors of orgs/list-members are %v", got)
	}
	body := map[string]any{"message": "x", "status": "422", "errors": []any{}}
	for call, want := range map[[2]any]int{{"orgs/list-members", 422}: 3, {"orgs/get", 404}: 2, {"orgs/get", 503}: 2, {"other", 404}: 3} {
		if mediaType, got := c.ErrorForm(call[0].(string), call[1].(int), body, nil); len(got.(map[string]any)) != want || mediaType != "application/json" {
			t.Errorf("%v: got %s %v, want %d fields", call, mediaType, got, want)
		}
	}
	if got, want := c.Paging("teams/list"), (Paging{Page: "page", Size: "per_page", Default: 30}); got != want {
		t.Errorf("teams/list: got %+v, want %+v", got, want)
	}
	if got := c.Paging("orgs/get"); got != (Paging{}) {
		t.Errorf("orgs/get: got %+v", got)
	}
	if got, want := c.Paging("orgs/list"), (Paging{LastID: "since", ID: "id", Size: "per_page", Default: 30}); got != want {
		t.Errorf("orgs/list: got %+v, want %+v", got, want)
	}
}

// One vendor lists what is wrong as objects in one operation, and as texts in the next.
func TestTheFormOfAnErrorsList(t *testing.T) {
	body := map[string]any{"message": "x", "errors": []any{map[string]any{"field": "role", "code": "invalid"}}}
	for errors, want := range map[string]string{
		"{ type: array, items: { type: object, properties: { field: { type: string }, code: { type: string } } } }": "map[errors:[map[code:invalid field:role]] message:x]",
		"{ type: array, items: { type: string } }": "map[errors:[role: invalid] message:x]", "{ type: string }": "map[message:x]", "{ type: array, items: { type: integer } }": "map[message:x]",
		"{ type: array, items: { type: object, properties: { other: { type: string } } } }": "map[message:x]",
	} {
		c := newCodec(t, folder(t, "error: { type: object, properties: { message: { type: string }, more: { type: string } } }", "error: { type: object, properties: { message: { type: string }, errors: "+errors+" } }"))
		if _, got := c.ErrorForm("things/get", 404, map[string]any{"message": "x"}, map[string]any{"errors": body["errors"]}); fmt.Sprint(got) != want {
			t.Errorf("%s: got %v, want %s", errors, got, want)
		}
	}
}

// The template of a vendor's errors can have lists and objects, and a number where the schema wants one.
func TestTheFormOfAnError(t *testing.T) {
	more := map[string]any{"errors": []any{map[string]any{"field": "role", "code": "invalid"}}}
	for _, tc := range []struct{ schema, body, want string }{
		{"{ type: object, required: [errors], properties: { errors: { type: array, items: { type: string } } } }", `{"errors": ["no"]}`, `{"errors":["role: invalid"]}`},
		{"{ type: object, required: [errors], properties: { errors: { type: array, items: { type: object, required: [title], properties: { title: { type: string } } } } } }", `{"errors": [{"title": "no", "x": 1}]}`, `{"errors":[{"title":"no"}]}`},
		{"{ type: object, properties: { error: { type: object, properties: { code: { type: integer }, message: { type: string } } } } }", `{"error": {"code": "404", "message": "no"}}`, `{"error":{"code":404,"message":"no"}}`},
		{"{ type: object, properties: { status: { type: string } } }", `{"status": "404"}`, `{"status":"404"}`},
		{"{ type: array, items: { type: object, properties: { message: { type: string } } } }", `[{"message": "no"}]`, `[{"message":"no"}]`},
		{"{ type: object, properties: { other: { type: string } } }", `{"message": "no"}`, `{}`},
		{"{ type: object, required: [errors], properties: { errors: { type: array, items: { type: object, required: [title, code], properties: { title: { type: string }, code: { type: integer }, kind: { type: string } } } } } }", `{"errors": ["no"]}`, `{"errors":[{"code":404,"title":"no"}]}`},
		{"{ type: object, required: [title, kind, retry], properties: { title: { type: string }, kind: { type: string, enum: [bad] }, retry: { type: boolean } } }", `{"docs": "https://x", "message": "no"}`, `{"kind":"bad","retry":false,"title":"no"}`},
	} {
		c := newCodec(t, folder(t, "error: { type: object, properties: { message: { type: string }, more: { type: string } } }", "error: "+tc.schema))
		var body any
		if err := json.Unmarshal([]byte(tc.body), &body); err != nil {
			t.Fatal(err)
		}
		_, out := c.ErrorForm("things/get", 404, body, more)
		if got, err := json.Marshal(out); err != nil || string(got) != tc.want {
			t.Errorf("%s: got %s, %v, want %s", tc.schema, got, err, tc.want)
		}
	}
}

// A stored object has more than each answer shows, also inside.
func TestOnlyDeclaredInside(t *testing.T) {
	c := newCodec(t, folder(t))
	got := c.OnlyDeclared("things/list", 200, []any{map[string]any{
		"name": "a", "own": 1, "owner": map[string]any{"login": "x", "own": 1}, "labels": map[string]any{"l": map[string]any{"email": "x", "own": 1}}, "free": map[string]any{"any": 1},
	}})
	want := []any{map[string]any{"name": "a", "owner": map[string]any{"login": "x"}, "labels": map[string]any{"l": map[string]any{"email": "x"}}, "free": map[string]any{"any": 1}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// The fields of a list's items, whether the answer is the list or has it.
func TestOnlyDeclaredItem(t *testing.T) {
	c := newCodec(t, folder(t))
	for op, want := range map[string]map[string]any{
		"things/list": {"name": "a"}, "things/search": {"login": "x"}, "things/get": {"name": "a", "login": "x", "own": 1}, // which has no list
	} {
		if got := c.OnlyDeclaredItem(op, 200, map[string]any{"name": "a", "login": "x", "own": 1}); !reflect.DeepEqual(got, any(want)) {
			t.Errorf("%s: got %v, want %v", op, got, want)
		}
	}
}

func TestPlaceOf(t *testing.T) {
	const ref = "#/components/schemas/team"
	for schema, want := range map[string]string{
		"{ $ref: \"" + ref + "\" }": "", "{ type: object, properties: { team: { $ref: \"" + ref + "\" } } }": "/team",
		"{ type: object, properties: { a/b: { allOf: [{ $ref: \"" + ref + "\" }] }, n: { type: integer } } }": "/a~1b",
		"{ allOf: [{ type: object, properties: { team: { $ref: \"" + ref + "\" } } }, { type: object }] }":    "/team",
		"{ type: object, properties: { a: { $ref: \"" + ref + "\" }, b: { $ref: \"" + ref + "\" } } }":        "",
		"{ type: object, properties: { teams: { type: array, items: { $ref: \"" + ref + "\" } } } }":          "", "{ type: object }": "",
	} {
		c := newCodec(t, folder(t, `200: { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/thing" }`, `200: { description: ok, content: { application/json: { schema: `+schema))
		if got := c.PlaceOf("things/get", 200, ref); got != want {
			t.Errorf("%s: got %q, want %q", schema, got, want)
		}
	}
}
