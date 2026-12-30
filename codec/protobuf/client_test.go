package protobuf

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

func asText(v any) string {
	data, _ := json.Marshal(v) // plain values
	return string(data)
}

func TestParams(t *testing.T) {
	c := newCodec(t)
	y, _ := yardCodec(t)
	of := func(c *Codec, id string) string {
		var out []string
		for _, p := range c.Params(id) {
			out = append(out, fmt.Sprintf("%s %v %s %s", p.Name, p.Required, asText(p.Valid), asText(p.Invalid)))
			for _, value := range p.Valid {
				if c.refuses(id, p.Name, value) {
					t.Errorf("%s: %s is refused with %v", id, p.Name, value)
				}
			}
		}
		return strings.Join(out, "\n")
	}
	for id, want := range map[string]string{
		getCrate: `name true null [null,"not-a-name"]`,
		list: `parent true null [null,"not-a-name"]
pageSize false null []
pageToken false null null
state false ["STORED","MOVING"] [3]
readMask false null null`,
		"depot.v1.Depot/Load": "",
	} {
		if got := strings.ReplaceAll(of(c, id), " []", " null"); got != strings.ReplaceAll(want, " []", " null") {
			t.Errorf("%s has\n%s", id, got)
		}
	}
	// An enum with the last number that there is, a list, a name that is that of a parent, and types of which nobody knows the names.
	want := `id false null null
lanes false null [["not-a-name"]]
yard false null ["not-a-name"]
planned false null ["not-a-name"]
any false null null
other false null null
options false null null
brand false ["LAST"] null`
	got := strings.Split(strings.ReplaceAll(of(y, "yard.v1.Yard/Move"), " []", " null"), "\n")
	order := strings.Split(want, "\n")
	slices.Sort(got)
	slices.Sort(order)
	if !slices.Equal(got, order) {
		t.Errorf("the yard has\n%s", strings.Join(got, "\n"))
	}
	if !c.Needs(getCrate) || c.Needs("depot.v1.Depot/Load") || y.Needs("yard.v1.Yard/Move") || c.Errors(list) != nil {
		t.Error("what an operation needs is another thing")
	}
	if got := joined(c.Untried(list)); got != "query/pageSize query/pageToken query/readMask" {
		t.Errorf("untried are %s", got)
	}
}

func TestValuesOfABoolean(t *testing.T) {
	y, spec := yardCodec(t)
	truck := spec.Method("yard.v1.Yard/Move").Output()
	if valid, _ := y.values(truck.Fields().ByName("full")); asText(valid) != "[true,false]" {
		t.Errorf("with presence: %v", valid)
	}
	options := spec.Method("yard.v1.Yard/Move").Input().Fields().ByName("options").Message()
	if valid, _ := y.values(options.Fields().ByName("fast")); asText(valid) != "[true]" {
		t.Errorf("without it, false is not sent: %v", valid)
	}
}

func TestBuild(t *testing.T) {
	c := newCodec(t)
	for name, tc := range map[string]struct {
		params map[string]any
		sent   string // the view of it
		err    string
		misfit string
	}{
		"all":                                   {map[string]any{"parent": "depots/north", "pageSize": json.Number("2"), "state": "MOVING", "readMask": "name,createTime"}, `{"pageSize":2,"parent":"depots/north","readMask":"name,createTime","state":"MOVING"}`, "", ""},
		"a nil":                                 {map[string]any{"parent": nil}, `{}`, "", "/parent is missing"},
		"a number that no enum has":             {map[string]any{"parent": "depots/north", "state": 7}, `{"parent":"depots/north","state":7}`, "", "/state is no value of the enum"},
		"a name of no pattern":                  {map[string]any{"parent": "north"}, `{"parent":"north"}`, "", "/parent is no name that the pattern of the resource allows"},
		"a path that there is not":              {map[string]any{"parent": "depots/north", "readMask": "colour"}, `{"parent":"depots/north","readMask":"colour"}`, "", "/readMask has a path that leads to no field"},
		"none, of a field that has to be there": {nil, `{}`, "", "/parent is missing"},
		"another name":                          {map[string]any{"parent": "depots/north", "page_size": 2}, "", "page_size is called pageSize here", "page_size is called pageSize here"},
		"no field":                              {map[string]any{"parent": "depots/north", "colour": 2}, "", "colour is no field of depot.v1.ListCratesRequest", "colour is no field of"},
		"a text for a number":                   {map[string]any{"parent": "depots/north", "pageSize": "many"}, "", "pageSize is no int32", "pageSize is no int32"},
	} {
		req, err := c.Build(list, tc.params)
		if (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: %v, want %q", name, err, tc.err)
		}
		if err == nil {
			if m := c.Identify(req); m.Op != list || m.Status != codec.Scoped || req.Method != http.MethodPost || req.Header.Get("Te") != "trailers" {
				t.Errorf("%s: %+v is %+v", name, req, m)
			}
			if seen, _ := c.View(list, req, nil); string(seen.Body) != tc.sent {
				t.Errorf("%s: sent is %s", name, seen.Body)
			}
		}
		got := c.Misfit(list, tc.params)
		if (len(got) == 0) != (tc.misfit == "") || len(got) > 0 && (len(got) != 1 || !strings.Contains("/"+got[0], tc.misfit)) {
			t.Errorf("%s: the misfits are %q", name, got)
		}
	}
	if got := c.Misfit(watch, nil); len(got) != 1 || got[0] != "parent is missing" {
		t.Errorf("a method without parameters: %q", got)
	}
	if _, err := c.Build("depot.v1.Depot/Load", nil); err == nil || c.Misfit("depot.v1.Depot/Load", nil) != nil {
		t.Error("a method outside the scope is built")
	}
}

func TestSent(t *testing.T) {
	c := newCodec(t)
	built := must(c.Build(list, map[string]any{"parent": "depots/north", "pageSize": 2}))
	overREST := rest("GET /v1/depots/north/crates?pageSize=2", "")
	for name, want := range map[string]string{"parent": `"depots/north"`, "pageSize": "2", "pageToken": `""`, "state": `"STATE_UNSPECIFIED"`} {
		for _, req := range []*codec.Request{built, overREST} {
			if got, was := c.Sent(list, req, name); !was || asText(got) != want {
				t.Errorf("%s of %s: %v, %v", name, req.Method, got, was)
			}
		}
	}
	for _, name := range []string{"readMask", "colour"} { // one that was not set, and none
		if _, was := c.Sent(list, built, name); was {
			t.Errorf("%s was sent", name)
		}
	}
	if _, was := c.Sent(list, call(list, []byte("no message")), "parent"); was {
		t.Error("something was read from what cannot be read")
	}
}

func TestReceived(t *testing.T) {
	c := newCodec(t)
	crate := `{"name":"depots/north/crates/a","sealed":false,"fragile":false,"weight":"0"}`
	for name, tc := range map[string]struct {
		op   string
		resp *codec.Response
		want string
	}{
		"one":      {getCrate, answer(fine, message(t, c, getCrate, true, crate)), `{"fragile":false,"name":"depots/north/crates/a"}`},
		"REST":     {list, restAnswer(200, `{"crates":[`+crate+`],"nextPageToken":""}`), `{"crates":[{"fragile":false,"name":"depots/north/crates/a"}]}`},
		"a stream": {watch, answer(fine, message(t, c, watch, true, `{"crate":`+crate+`}`), message(t, c, watch, true, `{}`)), `[{"crate":{"fragile":false,"name":"depots/north/crates/a"}},{}]`},
		"an error": {getCrate, answer(map[string]string{"Grpc-Status": "5"}), "null"},
	} {
		if got := asText(c.Received(tc.op, tc.resp, false)); got != tc.want {
			t.Errorf("%s: got %s", name, got)
		}
	}
}

func TestPlacesOf(t *testing.T) {
	c := newCodec(t)
	y, _ := yardCodec(t)
	for _, tc := range []struct {
		codec      *Codec
		op, schema string
		list       bool
		want       string
	}{
		{c, list, crateMessage, true, "/crates"}, {c, list, crateMessage, false, ""}, {c, list, "", true, "/crates"},
		{c, getCrate, crateMessage, false, "."}, {c, getCrate, crateMessage, true, ""}, {c, getCrate, "depot.v1.Crate.Size", false, "/size"},
		{c, watch, crateMessage, true, "/crate"}, {c, watch, crateMessage, false, "/crate"}, {c, watch, "depot.v1.CrateEvent", true, "."},
		{y, "yard.v1.Yard/Move", "yard.v1.Truck", false, "."}, {y, "yard.v1.Yard/Move", "yard.v1.Options", false, ""}, {y, "yard.v1.Yard/ListCodes", "", true, "/trucks"}, // a truck in a truck ends the way
	} {
		got := tc.codec.PlacesOf(tc.op, tc.schema, tc.list)
		for i := range got {
			if got[i] == "" {
				got[i] = "."
			}
		}
		if joined(got) != tc.want {
			t.Errorf("%s has %s (%v) at %q", tc.op, tc.schema, tc.list, got)
		}
	}
	if c.Items(list) != "/crates" || c.Items(getCrate) != "" || c.Items(watch) != "" {
		t.Error("the items are elsewhere")
	}
}

// A message that has another member of a oneof has nothing at a place that leads through the first one.
func TestInstead(t *testing.T) {
	c, _ := codecOf(t, protospec.File{Path: "a.proto", Text: `syntax = "proto3"; package a;
service S { rpc Watch(Event) returns (stream Event); }
message Event {
  oneof what { Thing thing = 1; bool idle = 2; Lost lost_events = 3; }
  Thing alone = 4; optional string note = 5; repeated Lost many = 6;
}
message Thing { oneof kind { Lost first = 1; Lost second = 2 [json_name = "a/b"]; } string name = 3; }
message Lost { int32 times = 1; }`})
	for at, want := range map[string]string{
		"/thing": "/idle /lostEvents", "/lostEvents/times": "/thing /idle", "/thing/first": "/idle /lostEvents /thing/a~1b", "/alone/a~1b": "/alone/first",
		"/thing/name": "/idle /lostEvents", "/alone": "", "/note": "", "": "", "/none": "", "/note/x": "", "/idle/x": "/thing /lostEvents", "/many": "", "/many/0/times": "", "/thing/none/x": "/idle /lostEvents",
	} {
		if got := strings.Join(c.Instead("a.S/Watch", at), " "); got != want {
			t.Errorf("%q: got %q, want %q", at, got, want)
		}
	}
	if got := c.Instead("a.S/None", "/thing"); got != nil {
		t.Errorf("an operation that is not there has %q", got)
	}
}

func TestStored(t *testing.T) {
	c := newCodec(t)
	object := map[string]any{"name": "a", "weight": json.Number("5"), "own": 1, "size": map[string]any{"width": 1, "depth": 2}, "labels": map[string]any{"x": "y"}}
	const crate = `{"createTime":null,"labels":{"x":"y"},"name":"a","sealed":false,"size":{"height":0,"width":1},"state":"STATE_UNSPECIFIED","weight":"5"}`
	for name, tc := range map[string]struct{ op, at, want string }{
		"itself": {getCrate, "", crate}, "in a list": {list, "/crates", crate}, "in a stream": {watch, "/crate", crate},
		"another message": {getCrate, "/size", `{"height":0,"width":0}`}, "nowhere": {getCrate, "/colour", asText(object)}, "a text": {getCrate, "/name/x", asText(object)}, "a map": {getCrate, "/labels", asText(object)},
	} {
		if got := asText(c.Stored(tc.op, tc.at, object, nil)); got != strings.ReplaceAll(tc.want, `"createTime":null,`, "") {
			t.Errorf("%s: got %s", name, got)
		}
	}
	wrong := map[string]any{"weight": "much"}
	if got := asText(c.Stored(getCrate, "", wrong, nil)); got != asText(wrong) {
		t.Errorf("what does not fit is %s", got)
	}
	y, _ := yardCodec(t)
	trucks := map[string]any{"behind": map[string]any{"b": map[string]any{"id": "x", "own": 1}}, "stops": []any{"s"}, "notes": map[string]any{"any": "thing"}, "own": 2}
	if got := asText(y.Stored("yard.v1.Yard/Move", "", trucks, nil)); !strings.Contains(got, `"behind":{"b":{`) || !strings.Contains(got, `"notes":{"any":"thing"}`) || strings.Contains(got, "own") {
		t.Errorf("a map of messages gives %s", got)
	}
}

func TestStoredUnderAMask(t *testing.T) {
	c := newCodec(t)
	object := map[string]any{"name": "a", "state": "STORED", "createTime": "2026-01-10T08:00:00Z", "weight": "5", "size": map[string]any{"width": 1, "height": 2}, "labels": map[string]any{"x": "y", "z": "w"}}
	defaults := `"labels":{},"name":"","sealed":false,"state":"STATE_UNSPECIFIED","weight":"0"`
	for mask, want := range map[string]string{
		"":                         `{"createTime":"2026-01-10T08:00:00Z","labels":{"x":"y","z":"w"},"name":"a","sealed":false,"size":{"height":2,"width":1},"state":"STORED","weight":"5"}`,
		"createTime":               `{"createTime":"2026-01-10T08:00:00Z",` + defaults + `}`,
		"crates.create_time":       `{"createTime":"2026-01-10T08:00:00Z",` + defaults + `}`,
		"size.width":               `{` + strings.Replace(defaults, `"state"`, `"size":{"height":0,"width":1},"state"`, 1) + `}`,
		"size.width,size.height":   `{` + strings.Replace(defaults, `"state"`, `"size":{"height":2,"width":1},"state"`, 1) + `}`,
		"labels.x":                 `{` + strings.Replace(defaults, `{}`, `{"x":"y"}`, 1) + `}`,
		"*":                        `{"createTime":"2026-01-10T08:00:00Z","labels":{"x":"y","z":"w"},"name":"a","sealed":false,"size":{"height":2,"width":1},"state":"STORED","weight":"5"}`,
		"createTime,nextPageToken": `{"createTime":"2026-01-10T08:00:00Z","labels":{"x":"y","z":"w"},"name":"a","sealed":false,"size":{"height":2,"width":1},"state":"STORED","weight":"5"}`,
	} {
		for way, req := range map[string]*codec.Request{
			"gRPC": must(c.Build(list, map[string]any{"parent": "depots/north", "readMask": mask})),
			"REST": rest("GET /v1/depots/north/crates?readMask="+mask, ""),
		} {
			if got := asText(c.Stored(list, "/crates", object, req)); got != want {
				t.Errorf("%s over %s: got %s", mask, way, got)
			}
		}
	}
	from := map[string]any{"list": []any{map[string]any{"a": 1, "b": 2, "c": 3}, "text"}}
	to := map[string]any{}
	take(to, from, []string{"list", "a"})
	take(to, from, []string{"list", "b"})
	take(to, from, []string{"other", "b"})
	if got := asText(to); got != `{"list":[{"a":1,"b":2},{}]}` {
		t.Errorf("a list gives %s", got)
	}
}
