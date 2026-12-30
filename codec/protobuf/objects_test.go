package protobuf

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

const crateMessage = "depot.v1.Crate"

func TestSchemas(t *testing.T) {
	c := newCodec(t)
	for name, want := range map[string]bool{crateMessage: true, "depot.v1.Crate.Size": true, "depot.v1.Crate.State": false, "depot.v1.LoadRequest": false, "Crate": false, "": false} {
		if c.HasSchema(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
	if !c.Declares(list, 200) || !c.Declares(list, 404) || c.Declares(list, 409) || c.Declares("depot.v1.Depot/Load", 200) {
		t.Error("the statuses are not those of the scope")
	}
}

func TestCheckObject(t *testing.T) {
	c := newCodec(t)
	for name, tc := range map[string]struct {
		object map[string]any
		want   []codec.Finding
	}{
		"right":           {map[string]any{"name": "a", "sealed": false, "inner": 1}, nil},
		"undeclared":      {map[string]any{"colour": "secret"}, []codec.Finding{{Kind: contract.ResFieldUndeclared, At: "/colour", Rule: "is not declared by " + crateMessage}}},
		"of a wrong kind": {map[string]any{"size": map[string]any{"width": "secret"}}, []codec.Finding{{Kind: contract.ResBodyInvalid, At: "/size/width", Rule: "is no int32"}}},
	} {
		if got := c.CheckObject(crateMessage, tc.object, []string{"inner"}); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %v", name, got)
		}
	}
	if got := c.CheckObject("other", nil, nil); len(got) != 1 {
		t.Errorf("a message that there is not: %v", got)
	}
}

func TestIsText(t *testing.T) {
	c := newCodec(t)
	for path, want := range map[string]bool{"name": true, "weight": false, "labels.a": true, "labels": false, "size.width": false, "other": false, "name.x": false, "size": false, "other.x": false} {
		if c.IsText(crateMessage, strings.Split(path, ".")) != want {
			t.Errorf("%s: %v", path, !want)
		}
	}
	if !c.IsText("depot.v1.ListCratesResponse", []string{"crates", "[]", "name"}) || c.IsText("depot.v1.ListCratesResponse", []string{"crates", "[]"}) || c.IsText("other", []string{"name"}) {
		t.Error("the items of a list are read otherwise")
	}
}

func TestAsRead(t *testing.T) {
	c := newCodec(t)
	n := func(text string) json.Number { return json.Number(text) }
	crate := func(state, weight any, time string) map[string]any {
		return map[string]any{"state": state, "weight": weight, time: "2026-01-10T08:00:00Z", "size": map[string]any{"width": n("1")}, "labels": map[string]any{"weight": "1"}, "own_one": n("3")}
	}
	got := c.AsRead("depot.v1.ListCratesResponse", map[string]any{"crates": []any{crate(n("1"), n("12345678901234567"), "create_time"), crate("MOVING", "7", "createTime"), crate(n("9"), n("0"), "createTime")}, "next_page_token": ""})
	want := map[string]any{"crates": []any{crate("STORED", "12345678901234567", "createTime"), crate("MOVING", "7", "createTime"), crate(n("9"), "0", "createTime")}, "nextPageToken": ""}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	if got := c.AsRead("other", want); !reflect.DeepEqual(got, want) {
		t.Errorf("an unknown message gives %v", got)
	}
}

func TestLeavesOut(t *testing.T) {
	c := newCodec(t)
	whole := map[string]any{"name": "a", "state": "STORED", "sealed": false, "weight": "0", "labels": map[string]any{}, "size": map[string]any{"width": 1, "height": 0}}
	for name, tc := range map[string]struct {
		message string
		object  map[string]any
		want    string
	}{
		"nothing":           {crateMessage, whole, ""},
		"all":               {crateMessage, map[string]any{}, "/labels /name /sealed /state /weight"},
		"one that is null":  {crateMessage, map[string]any{"name": "a", "state": "STORED", "sealed": nil, "weight": "0", "labels": map[string]any{}}, "/sealed"},
		"in a list":         {"depot.v1.ListCratesResponse", map[string]any{"crates": []any{whole, map[string]any{"name": "a", "size": map[string]any{}}}, "next_page_token": ""}, "/crates/*/labels /crates/*/sealed /crates/*/size/height /crates/*/size/width /crates/*/state /crates/*/weight"},
		"a request":         {"depot.v1.GetCrateRequest", map[string]any{}, ""},
		"no message at all": {"other", map[string]any{}, ""},
	} {
		if got := strings.Join(c.LeavesOut(tc.message, tc.object), " "); got != tc.want {
			t.Errorf("%s: got %s", name, got)
		}
	}
}

// Names, maps of messages and messages that hold themselves, which the depot does not have.
func TestObjectsOfAnotherSpecification(t *testing.T) {
	spec, err := protospec.Compile([]protospec.File{{Path: "a/v1/a.proto", Text: `syntax = "proto3"; package a.v1; import "google/protobuf/struct.proto";
		message Tree { map<string, Tree> parts = 1; int64 size = 2; google.protobuf.Struct free = 3; }
		message Request {}
		service Trees { rpc Get(Request) returns (Tree); }`}})
	if err != nil {
		t.Fatal(err)
	}
	c := &Codec{files: spec.Files, types: types{spec.Types}, operations: map[string]*operation{"a.v1.Trees/Get": {method: spec.Method("a.v1.Trees/Get")}}}
	free := map[string]any{"fields": json.Number("1")} // which is also the name of a field of Struct
	tree := map[string]any{"size": json.Number("1"), "free": free, "parts": map[string]any{"size": map[string]any{"size": json.Number("2")}}}
	if got := strings.Join(c.LeavesOut("a.v1.Tree", tree), " "); got != "/parts/*/parts" {
		t.Errorf("got %s", got)
	}
	// An object of JSON is the emulator's own, even one that looks like the message that carries it.
	if got := c.LeavesOut("a.v1.Tree", map[string]any{"size": json.Number("1"), "parts": map[string]any{}, "free": map[string]any{"other": true}}); len(got) != 0 {
		t.Errorf("got %s of an object of JSON", got)
	}
	carried := map[string]any{"free": map[string]any{"fields": map[string]any{"a": map[string]any{"number_value": json.Number("1")}}}}
	if got := c.AsRead("a.v1.Tree", carried); !reflect.DeepEqual(got, carried) {
		t.Errorf("got %v of an object of JSON", got)
	}
	want := map[string]any{"size": "1", "free": free, "parts": map[string]any{"size": map[string]any{"size": "2"}}}
	if got := c.AsRead("a.v1.Tree", tree); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}
