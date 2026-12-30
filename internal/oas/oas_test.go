package oas

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func parse(t *testing.T, text string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestWalkTellsNamesFromKeywords(t *testing.T) {
	doc := parse(t, `{
		"properties": {"default": {"$ref": "a"}, "example": {"$ref": "b"}, "enum": {"$ref": "c"}, "x-y": {"$ref": "d"}, "properties": {"properties": {"const": {"$ref": "e"}}}},
		"default": {"$ref": "no"}, "example": {"$ref": "no"}, "enum": [{"$ref": "no"}], "const": {"$ref": "no"}, "x-z": {"$ref": "no"},
		"examples": {"one": {"$ref": "f"}, "two": {"value": {"$ref": "no"}}},
		"parameters": [{"schema": {"$ref": "g"}}],
		"responses": {"default": {"$ref": "h"}},
		"a/b": {"m~n": {"$ref": "i"}}
	}`)
	got := map[string]string{}
	err := Walk(doc, "", func(pointer string, object map[string]any) error {
		if ref, ok := object["$ref"].(string); ok {
			got[ref] = pointer
		}
		return nil
	})
	want := map[string]string{
		"a": "/properties/default", "b": "/properties/example", "c": "/properties/enum", "d": "/properties/x-y",
		"e": "/properties/properties/properties/const", "f": "/examples/one", "g": "/parameters/0/schema",
		"h": "/responses/default", "i": "/a~1b/m~0n",
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v\nwant %v", got, err, want)
	}
}

const document = `{"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {}, "components": {"schemas": {
	"a": {"type": "string", "pattern": "^a(?=b)"},
	"b": {"type": "object", "properties": {"pattern": {"type": "string", "pattern": "^b$"}}, "allOf": [{"properties": {"c": {"type": "string", "pattern": "(?<!x)y"}}}]}}}}`

func TestLoadLeavesOutUncheckedPatterns(t *testing.T) {
	unchecked := UncheckedPatterns(parse(t, document))
	want := []string{"/components/schemas/a/pattern", "/components/schemas/b/allOf/0/properties/c/pattern"}
	if !slices.Equal(unchecked, want) {
		t.Fatalf("got %v, want %v", unchecked, want)
	}
	if _, err := Load([]byte(document), nil); err == nil {
		t.Error("the document loads with a pattern that Go cannot compile")
	}
	doc, err := Load([]byte(document), unchecked)
	if err != nil {
		t.Fatal(err)
	}
	schemas := doc.Components.Schemas
	if err := schemas["a"].Value.VisitJSON("anything"); err != nil {
		t.Errorf("the pattern is still checked: %v", err)
	}
	if err := schemas["b"].Value.VisitJSON(map[string]any{"pattern": "no"}); err == nil {
		t.Error("a pattern that Go can compile is not checked")
	}
}

func TestLoadRefuses(t *testing.T) {
	for _, tc := range []struct {
		text      string
		unchecked []string
		want      string
	}{
		{`{`, nil, ""},
		{`{"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {"/a": {"$ref": "other.json"}}}`, nil, "external"},
		{`{"openapi": "3.0.3", "paths": {}}`, nil, "info"},
		{document, []string{"/components/schemas/z/pattern"}, "is not in the document"},
		{document, []string{"/components/schemas/b/allOf/9/pattern"}, "is not in the document"},
		{document, []string{"/components/schemas/b/allOf/0"}, "is not in the document"},
		{document, []string{"/components/schemas/b/properties/pattern"}, "is not a pattern"},
		{document, []string{"/components/schemas/b"}, "is not a pattern"},
		{document, []string{""}, "is not the pointer of a pattern"},
	} {
		if _, err := Load([]byte(tc.text), tc.unchecked); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%.60s %v: got %v, want %q", tc.text, tc.unchecked, err, tc.want)
		}
	}
}
