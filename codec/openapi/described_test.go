package openapi

import (
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// silentFolder is a vendor whose specification does not say what an operation answers with.
func silentFolder(t *testing.T, answers ...contract.DescribedAnswer) *contract.Folder {
	f := folder(t, `200: { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/thing" } } } }`, `200: { $ref: "#/components/responses/silent" }`,
		"components:\n", "components:\n  responses: { silent: { description: ok, headers: { X-Kind: { required: true, schema: { type: string } } } } }\n")
	f.Config.Answers = answers
	return f
}

func described(schema map[string]any) contract.DescribedAnswer {
	return contract.DescribedAnswer{Op: "things/get", Status: 200, Name: "File", Schema: schema, Docs: "https://example.com"}
}

func TestAnswersThatTheSpecificationLeavesOut(t *testing.T) {
	file := map[string]any{"type": "object", "required": []any{"content"}, "properties": map[string]any{"content": map[string]any{"type": "string", "maxLength": 10}, "by": map[string]any{"$ref": "#/components/schemas/error"}}}
	const whole = `{"content": "a", "by": {"message": "b"}}`
	kind := "X-Kind: file"
	for name, tc := range map[string]struct {
		folder *contract.Folder
		body   string
		want   string
	}{
		"nobody describes it":       {silentFolder(t), whole, "res.body-invalid body the answer has no body in the specification"},
		"the answer":                {silentFolder(t, described(file)), whole, ""},
		"a field that is missing":   {silentFolder(t, described(file)), `{}`, "res.body-invalid /content required"},
		"a field of the wrong type": {silentFolder(t, described(file)), `{"content": 1}`, "res.body-invalid /content type: string"},
		"a field with a wrong name": {silentFolder(t, described(file)), `{"content": "a", "contents": "b"}`, "res.field-undeclared /contents is not declared"},
	} {
		c := newCodec(t, tc.folder)
		req := request(get, "")
		if got := text(c.CheckResponse(req, c.Identify(req), answer(200, tc.body, kind))); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
		if isDescribed := len(tc.folder.Config.Answers) > 0; c.HasBody("things/get", 200) != isDescribed || c.HasSchema("#/components/schemas/File") != isDescribed {
			t.Errorf("%s: the codec does not know of the body", name)
		}
	}
	// What else the specification says of the answer stays.
	c, req := newCodec(t, silentFolder(t, described(file))), request(get, "")
	if got := text(c.CheckResponse(req, c.Identify(req), answer(200, whole))); !strings.Contains(got, "header/X-Kind is missing") {
		t.Errorf("without the header: got %q", got)
	}
}

// A vendor can have an answer wrong. Then the description stands in its place, and says why.
func TestAnswersThatTheSpecificationHasWrong(t *testing.T) {
	a := described(map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/thing"}})
	a.Instead = "has one thing, and the vendor sends a list"
	f := folder(t)
	f.Config.Answers = []contract.DescribedAnswer{a}
	for body, want := range map[string][2]string{`[{"name": "a"}]`: {"", "res.body-invalid body type: object"}, `{"name": "a"}`: {"res.body-invalid body type: array", ""}} {
		for i, c := range []*Codec{newCodec(t, f), newCodec(t, folder(t))} {
			req := request(get, "")
			if got := text(c.CheckResponse(req, c.Identify(req), answer(200, body))); got != want[i] && (want[i] == "" || !strings.HasPrefix(got, "res.body-invalid")) {
				t.Errorf("%s: got %q, want %q", body, got, want[i])
			}
		}
	}
}

func TestAnswersThatCannotBeDescribed(t *testing.T) {
	file := map[string]any{"type": "object"}
	change := func(f func(*contract.DescribedAnswer)) contract.DescribedAnswer {
		a := described(file)
		f(&a)
		return a
	}
	for want, a := range map[string]contract.DescribedAnswer{
		"answers[1]: the specification says already what things/list answers with the status 200": change(func(a *contract.DescribedAnswer) { a.Op = "things/list" }),
		"answers[1]: the specification has no body for things/get with the status 200":            change(func(a *contract.DescribedAnswer) { a.Instead = "is wrong" }),
		"answers[1]: the specification does not have the status 202 for things/get":               change(func(a *contract.DescribedAnswer) { a.Status = 202 }),
		"answers[1]: the specification has a schema thing already":                                change(func(a *contract.DescribedAnswer) { a.Name = "thing" }),
		"with the answers of harness.yaml:":                                                       described(map[string]any{"type": "nothing"}),
	} {
		// The first is one of another specification, or of another issue, and is left alone.
		f := silentFolder(t, contract.DescribedAnswer{Op: "elsewhere", Status: 200, Name: "Other", Schema: file}, a)
		if _, err := New(f, "rest"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
	f := silentFolder(t, described(file))
	before := slices.Clone(f.Specs["rest"].SubsetData)
	newCodec(t, f)
	if !slices.Equal(before, f.Specs["rest"].SubsetData) {
		t.Error("the subset was changed")
	}
}
