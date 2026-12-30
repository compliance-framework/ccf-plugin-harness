package protobuf

import (
	"fmt"
	"maps"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

func joined(names []string) string { return strings.Join(names, " ") }

func TestFieldsAndDefaults(t *testing.T) {
	c := newCodec(t)
	const page = "/* /crates /crates/* /crates/labels /crates/name /crates/sealed /crates/state /crates/weight /nextPageToken"
	for name, tc := range map[string]struct{ op, text, has, lacks, unset, set string }{
		"nothing in it":             {list, `{}`, "/* /crates /nextPageToken", "/crates/*", "", ""},
		"a crate with its defaults": {list, `{"crates": [{"name": "a", "state": "STORED"}]}`, page, "/crates/createTime /crates/fragile /crates/size", "/crates/labels /crates/sealed /crates/weight", "/crates/name"},
		"one of two has it": {list, `{"crates": [{"sealed": true, "fragile": false}, {"name": "a", "state": "STORED", "weight": 1}]}`, strings.Replace(page, "/crates/labels", "/crates/fragile /crates/labels", 1),
			"/crates/createTime /crates/size", "/crates/labels", "/crates/name /crates/sealed /crates/weight"},
		"an enum that says nothing": {getCrate, `{"name": "a", "size": {"width": 1}}`, "/* /labels /name /sealed /size /size/* /size/height /size/width /weight", "/createTime /fragile /state",
			"/labels /sealed /size/height /weight", "/name /size/width"},
	} {
		resp := answer(fine, message(t, c, tc.op, true, tc.text))
		has, lacks := c.Fields(tc.op, resp)
		unset, set := c.Defaults(tc.op, resp)
		if joined(has) != tc.has || joined(lacks) != tc.lacks {
			t.Errorf("%s:\nhas   %s\nlacks %s", name, joined(has), joined(lacks))
		}
		if joined(unset) != tc.unset || joined(set) != tc.set {
			t.Errorf("%s:\nunset %s\nset   %s", name, joined(unset), joined(set))
		}
	}
	event := message(t, c, watch, true, `{"crate": {}}`)
	if has, lacks := c.Fields(watch, answer(fine, nil, event)); !slices.Contains(has, "/crate") || !slices.Contains(lacks, "/time") || slices.Contains(lacks, "/crate") {
		t.Errorf("a stream has %v and lacks %v", has, lacks)
	}
	if has, lacks := c.Fields(watch, answer(fine)); has != nil || joined(lacks) != "/*" {
		t.Errorf("an empty stream has %v and lacks %v", has, lacks)
	}
	for name, resp := range map[string]*codec.Response{
		"an error": answer(map[string]string{"Grpc-Status": "5"}), "no status": answer(nil, nil), "two statuses": {Status: 200, Header: answer(nil).Header, Trailer: http.Header{"Grpc-Status": {"0", "5"}}, Body: answer(nil, nil).Body}, "a status of HTTP": {Status: 503, Trailer: answer(fine).Trailer}, "bytes that are nothing": answer(fine, []byte{0xff}),
	} {
		has, lacks := c.Fields(watch, resp)
		unset, set := c.Defaults(watch, resp)
		if len(has)+len(lacks)+len(unset)+len(set) != 0 {
			t.Errorf("%s: %v, %v, %v, %v", name, has, lacks, unset, set)
		}
	}
	if has, lacks := c.Fields("a.B/C", answer(fine, nil)); has != nil || lacks != nil {
		t.Errorf("an operation of nobody: %v, %v", has, lacks)
	}
}

// A specification says what stands in the values of a map, and the keys are data.
func TestFieldsInAMap(t *testing.T) {
	c, _ := orderCodec(t)
	for name, tc := range map[string]struct{ text, seen, missed, unset, set string }{
		"none":           {`{}`, "", "/named/*", "", ""},
		"one with 0":     {`{"named": {"7": {}}}`, "/named/* /named/*/* /named/*/inner /named/*/size", "/named/*/inner/*", "/named/*/size", ""},
		"one of two":     {`{"named": {"7": {}, "8": {"size": 1}}}`, "/named/* /named/*/* /named/*/inner /named/*/size", "/named/*/inner/*", "", "/named/*/size"},
		"one in another": {`{"named": {"7": {"inner": {"a": {"size": 1}}}}}`, "/named/* /named/*/* /named/*/inner /named/*/inner/* /named/*/inner/*/* /named/*/inner/*/inner /named/*/inner/*/size /named/*/size", "/named/*/inner/*/inner/*", "/named/*/size", "/named/*/inner/*/size"},
	} {
		resp := answer(fine, message(t, c, getOrder, true, tc.text))
		has, lacks := c.Fields(getOrder, resp)
		unset, set := c.Defaults(getOrder, resp)
		below := func(places []string) string {
			return joined(slices.DeleteFunc(slices.Clone(places), func(at string) bool { return !strings.HasPrefix(at, "/named/") }))
		}
		if below(has) != tc.seen || below(lacks) != tc.missed || below(unset) != tc.unset || below(set) != tc.set {
			t.Errorf("%s: has %v, lacks %v, unset %v, set %v", name, has, lacks, unset, set)
		}
	}
}

// An enum whose 0 is a value like the others says so by it. By convention one that ends with UNSPECIFIED is none.
func TestEnumsInFields(t *testing.T) {
	c, _ := orderCodec(t)
	for text, inUnset := range map[string]bool{`{}`: true, `{"kind": "FULL"}`: true, `{"kind": "HEADERS"}`: false} {
		resp := answer(fine, message(t, c, getOrder, true, text))
		has, lacks := c.Fields(getOrder, resp)
		unset, set := c.Defaults(getOrder, resp)
		if !slices.Contains(has, "/kind") || slices.Contains(lacks, "/kind") || slices.Contains(unset, "/kind") != inUnset || slices.Contains(set, "/kind") == inUnset {
			t.Errorf("%s: has %v, lacks %v, unset %v, set %v", text, has, lacks, unset, set)
		}
	}
}

func TestFieldsOfAOneof(t *testing.T) {
	c, _ := yardCodec(t)
	const move = "yard.v1.Yard/Move"
	for text, want := range map[string]string{
		`{}`:                            "/behind/* /fuel /full /horses /notes /pulledBy",
		`{"horses": 0, "full": false}`:  "/behind/* /notes",
		`{"pulledBy": {}, "notes": {}}`: "/behind/* /full /pulledBy/behind/* /pulledBy/fuel /pulledBy/full /pulledBy/horses /pulledBy/notes /pulledBy/pulledBy",
	} {
		_, lacks := c.Fields(move, answer(fine, message(t, c, move, true, text)))
		// google.protobuf.Any has a form of its own in JSON, so a list of them lacks nothing.
		if got := joined(lacks); got != want {
			t.Errorf("%s: lacks %s", text, got)
		}
	}
	unset, _ := c.Defaults(move, answer(fine, nil))
	if got := joined(unset); got != "/id /load /name /plate /stops" {
		t.Errorf("unset: %s", got)
	}
}

func TestNames(t *testing.T) {
	c := newCodec(t)
	names := func(c *Codec, op string, status int) string {
		return joined(slices.Sorted(maps.Keys(c.Names(op, status))))
	}
	for status, want := range map[int]string{
		0:   "pageSize pageToken parent readMask state",
		200: "crates createTime fragile height labels name nextPageToken sealed size state weight width",
	} {
		if got := names(c, list, status); got != want {
			t.Errorf("%d: got %s", status, got)
		}
	}
	failed := c.Names(list, 404)
	for _, name := range []string{"error", "code", "message", "status", "details", "@type", "retryDelay", "fieldViolations", "description"} {
		if !failed[name] {
			t.Errorf("an error can have no %s", name)
		}
	}
	if failed["crates"] || names(c, "a.B/C", 200) != "" {
		t.Error("there are names of nothing")
	}
	yard, _ := yardCodec(t)
	if got := names(yard, "yard.v1.Yard/Move", 200); got != "@type behind fuel full horses id load name notes plate pulledBy stops" {
		t.Errorf("got %s", got)
	}
}

func TestPlaces(t *testing.T) {
	depot := newCodec(t)
	yard, _ := yardCodec(t)
	for _, tc := range []struct {
		c     *Codec
		op    string
		names string
		want  string
	}{
		{depot, list, "name", "/crates/name"},
		{depot, list, "create_time", "/crates/createTime"},
		{depot, list, "createTime", "/crates/createTime"},
		{depot, list, "crates name", "/crates/name"},
		{depot, list, "size width", "/crates/size/width"},
		{depot, list, "labels env", "/crates/labels"},
		{depot, list, "crates labels env x", "/crates/labels"},
		{depot, list, "size depth", ""},
		{depot, list, "name env", ""},
		{depot, list, "", ""},
		{depot, "a.B/C", "name", ""},
		{yard, "yard.v1.Yard/Move", "id", "/id"}, // the nearest one
		{yard, "yard.v1.Yard/Move", "pulled_by id", "/pulledBy/id"},
		{yard, "yard.v1.Yard/Move", "pulled_by pulled_by id", "/pulledBy/pulledBy/id"},
		{yard, "yard.v1.Yard/Move", "notes who", "/notes"},
		{yard, "yard.v1.Yard/Move", "behind", "/behind"},
		{yard, "yard.v1.Yard/Move", "behind red", "/behind/*"},
		{yard, "yard.v1.Yard/Move", "behind red pulled_by id", "/behind/*/pulledBy/id"},
		{yard, "yard.v1.Yard/Move", "behind id", "/behind/*/id"}, // a plugin can take the values alone
		{yard, "yard.v1.Yard/Move", "behind red behind blue id", "/behind/*/behind/*/id"},
		{yard, "yard.v1.Yard/Move", "behind red nobody", ""},
		{yard, "yard.v1.Yard/Move", "nobody", ""},
	} {
		if got := joined(tc.c.Places(tc.op, strings.Fields(tc.names))); got != tc.want {
			t.Errorf("%q of %s: got %q", tc.names, tc.op, got)
		}
	}
}

// Types that lead to each other in very many ways are given up, and not followed for ever.
func TestPlacesHasAnEnd(t *testing.T) {
	text := "syntax = \"proto3\"; package a; service S { rpc Get(M0) returns (M0); } message M6 { string x = 1; }"
	for i := range 6 {
		text += fmt.Sprintf("\nmessage M%d {", i)
		for n := range 14 {
			text += fmt.Sprintf(" M%d f%d = %d;", i+1, n, n+1)
		}
		text += " }"
	}
	spec, err := protospec.Compile([]protospec.File{{Path: "a.proto", Text: text}})
	if err != nil {
		t.Fatal(err)
	}
	c := &Codec{files: spec.Files, operations: map[string]*operation{"a.S/Get": {method: spec.Method("a.S/Get")}}}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got := c.Places("a.S/Get", []string{"y"})
	if runtime.ReadMemStats(&after); got != nil || after.TotalAlloc-before.TotalAlloc > 50<<20 {
		t.Errorf("%d places, for %d bytes", len(got), after.TotalAlloc-before.TotalAlloc)
	}
}
