package protobuf

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

func rest(call, body string) *codec.Request {
	method, address, _ := strings.Cut(call, " ")
	path, query, _ := strings.Cut(address, "?")
	return &codec.Request{Method: method, Path: path, RawQuery: query, Body: []byte(body), Header: http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer emu_a"}}}
}

func TestCheckRESTRequest(t *testing.T) {
	c := newCodec(t)
	const north = "GET /v1/depots/north/crates"
	for name, tc := range map[string]struct {
		call, body string
		want       []string
	}{
		"as the clients of Google send it": {north + "?%24alt=json%3Benum-encoding%3Dint&pageSize=2&pageToken=x&readMask=name%2CcreateTime&state=STORED", "", nil},
		"by the names of the .proto":       {north + "?$alt=json&page_size=2&read_mask=create_time&state=1&$prettyPrint=true", "", nil},
		"a mask for everything":            {north + "?readMask=*", "", nil},
		"a mask that is empty":             {north + "?readMask=", "", nil},
		"nothing asked for":                {north, "", nil},
		"a parameter of nobody":            {north + "?colour=" + marker, "", []string{"req.param-undeclared query/colour: is not declared"}},
		"below a field without fields":     {north + "?pageSize.x=1", "", []string{"req.param-undeclared query/pageSize.x: is not declared"}},
		"below a mask":                     {north + "?readMask.paths=name", "", []string{"req.param-undeclared query/readMask.paths: is not declared"}},
		"no number":                        {north + "?pageSize=" + marker, "", []string{"req.param-invalid query/pageSize: is no int32"}},
		"a number twice":                   {north + "?pageSize=1&pageSize=2", "", []string{"req.param-invalid query/pageSize: is no int32"}},
		"no value of the enum":             {north + "?state=" + marker, "", []string{"req.param-invalid query/state: is no value of depot.v1.Crate.State"}},
		"a number that the enum has not":   {north + "?state=77", "", []string{"req.body-invalid /state: enum"}},
		"what the path has":                {north + "?parent=depots/south", "", []string{"req.param-invalid query/parent: is in the path already"}},
		"a mask of nothing":                {north + "?readMask=nobody", "", []string{"req.body-invalid /readMask: field mask"}},
		"a query that is not encoded":      {north + "?a=%zz", "", []string{"req.param-invalid query: is not encoded as a query"}},
		"another form":                     {north + "?$alt=media", "", []string{"req.param-invalid query/$alt: is not json or json;enum-encoding=int, the forms that the harness has"}},
		"two forms":                        {north + "?alt=json&alt=json", "", []string{"req.param-invalid query/alt: is not json or json;enum-encoding=int, the forms that the harness has"}},
		"pretty as nobody can be":          {north + "?prettyPrint=" + marker, "", []string{"req.param-invalid query/prettyPrint: is not true or false"}},
		"a body where none belongs":        {north, "{}", []string{"req.body-invalid body: must be empty"}},
	} {
		req := rest(tc.call, tc.body)
		same(t, name, c.CheckRequest(req, c.Identify(req)), tc.want...)
	}
	routed := rest(north, "")
	routed.Header.Set("X-Goog-Request-Params", "parent=depots%2Fsouth")
	same(t, "routed elsewhere", c.CheckRequest(routed, c.Identify(routed)), "req.param-invalid header/x-goog-request-params: has another value than the request")
	routed.Header = http.Header{}
	routed.RawQuery = "key=emu_a"
	same(t, "a key that nobody declared", c.CheckRequest(routed, c.Identify(routed)), "req.auth-shape header/authorization: is missing", "req.param-undeclared query/key: is not declared")
	c.signIn = contract.SignIn{Kinds: []string{contract.AuthAPIKey}, Keys: map[string]string{contract.InQuery("key"): ""}}
	same(t, "a key", c.CheckRequest(routed, c.Identify(routed)))
	for call, want := range map[string]bool{north: false, north + "?pageToken=": false, north + "?pageToken=x": true, north + "?page_token=x": true} {
		if m := c.Identify(rest(call, "")); m.Op != list || m.NextPage != want {
			t.Errorf("%s: got %+v", call, m)
		}
	}
	// Which list it is of is all that the request says beside the page and its size.
	page := func(call string) codec.Page { return c.Identify(rest(call, "")).Pages[0] }
	first := page(north)
	for call, same := range map[string]bool{north + "?pageToken=x": true, north + "?page_token=x&pageSize=2": true, strings.Replace(north, "north", "south", 1) + "?pageToken=x": false} {
		if got := page(call); got.List != list || got.At != "x" || (got.Of == first.Of) != same || got.Loose {
			t.Errorf("%s: got %+v beside %+v", call, got, first)
		}
	}
}

func TestRESTBodies(t *testing.T) {
	c, _ := yardCodec(t)
	token := "gh" + "p_" + strings.Repeat("aB3", 12)
	const update, move = "PATCH /v1/trucks/a~b", "POST /v1/trucks/a~b:move"
	for name, tc := range map[string]struct {
		call, body string
		view       string
		want       []string
	}{
		"a field as the body":    {update + "?updateMask=plate", `{"plate": "x"}`, `{"truck":{"id":"trucks/a~b","plate":"x"},"updateMask":"plate"}`, nil},
		"with what the path has": {update + "?updateMask=plate", `{"plate": "x", "id": "trucks/a~b"}`, `{"truck":{"id":"trucks/a~b","plate":"x"},"updateMask":"plate"}`, nil},
		"with something else": {update + "?updateMask=plate", `{"plate": "x", "id": "trucks/a~c"}`, `{"truck":{"id":"trucks/a~b","plate":"x"},"updateMask":"plate"}`,
			[]string{"req.body-invalid /truck/id: has another value than the path"}},
		"no body":                    {update + "?updateMask=name", "", `{"truck":{"id":"trucks/a~b"},"updateMask":"name"}`, nil},
		"a field of the body":        {update + "?truck.name=x&updateMask=name", "{}", `{"truck":{"id":"trucks/a~b"},"updateMask":"name"}`, []string{"req.param-undeclared query/truck.name: belongs into the body"}},
		"everything as the body":     {move, `{"options": {"fast": true, "gear": 1}}`, `{"id":"trucks/a~b","options":{"fast":true,"gear":"FIRST"}}`, nil},
		"a parameter beside it":      {move + "?yard=yards/a", `{}`, `{"id":"trucks/a~b"}`, []string{"req.param-undeclared query/yard: belongs into the body"}},
		"a mask in the body":         {"POST /v1/trucks/a~b:move", `{"options": {"at": "2026-01-15T12:00:00Z"}}`, `{"id":"trucks/a~b","options":{"at":"2026-01-15T12:00:00Z"}}`, nil},
		"a field that there is not":  {move, `{"options": {"slow": "PLANTED"}}`, `{"options":{"slow":"PLANTED"}}`, []string{"req.body-field-undeclared /options/slow: is not declared by yard.v1.Options"}},
		"a value that does not fit":  {update + "?updateMask=plate", `{"plate": 1}`, `{"plate":1}`, []string{"req.body-invalid /truck/plate: is no string"}},
		"no JSON":                    {move, marker, "", []string{"req.body-invalid body: " + notStrict}},
		"something behind it":        {move, `{"options": {}} {"bogus": 1}`, "", []string{"req.body-invalid body: " + notStrict}},
		"a name twice":               {move, `{"options": {"gear": "NOTHING", "gear": 1}}`, "", []string{"req.body-invalid body: " + notStrict}},
		"bytes in what does not fit": {move, `{"options": {"key": "` + base64.StdEncoding.EncodeToString([]byte(token)) + `", "slow": 1}}`, `{"options":{"key":"` + token + `","slow":1}}`, []string{"req.body-field-undeclared /options/slow: is not declared by yard.v1.Options"}},
		"bytes in a field that does not fit": {update, `{"load": [{"@type": "x/yard.v1.Options", "key": "` + base64.StdEncoding.EncodeToString([]byte(token)) + `"}], "plate": 1}`, `{"load":[{"@type":"x/yard.v1.Options","key":"` + token + `"}],"plate":1}`,
			[]string{"req.body-invalid /truck/plate: is no string"}},
		"no UTF-8 in the path":       {"GET /v1/trucks/%ff:move", "", `{}`, []string{"req.param-invalid path/id: is not UTF-8"}},
		"no UTF-8 in the query":      {"GET /v1/trucks/a~b:move?yard=%ff&yard=a", "", `{"id":"trucks/a~b"}`, []string{"req.param-invalid query/yard: is not UTF-8"}},
		"a list":                     {"GET /v1/trucks/a~b:move?options.lanes=1&options.lanes=2", "", `{"id":"trucks/a~b","options":{"lanes":[1,2]}}`, nil},
		"nested ones":                {"GET /v1/trucks/a~b:move?options.fast=true&options.loud=false&options.at=2026-01-15T12:00:00Z&options.gear=01&options.key=_-8", "", `{"id":"trucks/a~b","options":{"at":"2026-01-15T12:00:00Z","fast":true,"gear":"FIRST","key":"[2 bytes that are no text]","loud":false}}`, nil},
		"a truth that is none":       {"GET /v1/trucks/a~b:move?options.fast=1", "", `{"id":"trucks/a~b"}`, []string{"req.param-invalid query/options.fast: is no bool"}},
		"a map":                      {"GET /v1/trucks/a~b:move?options.more.a=b", "", `{"id":"trucks/a~b"}`, []string{"req.param-undeclared query/options.more.a: is not declared"}},
		"a message":                  {"GET /v1/trucks/a~b:move?options=x", "", `{"id":"trucks/a~b"}`, []string{"req.param-invalid query/options: is no yard.v1.Options"}},
		"a stream":                   {"GET /v1/watch", "", "", []string{"req.body-invalid body: the harness does not have streams of answers over REST yet"}},
		"bytes":                      {"GET /v1/picture", "", "", []string{"req.body-invalid body: the harness does not have bodies of google.api.HttpBody yet"}},
		"an answer that is a field":  {"GET /v1/plate", "", "", []string{"req.body-invalid body: the harness does not have a REST call that has response_body yet"}},
		"another method of the path": {"GET /v1/a", "", "", []string{"req.body-invalid body: the harness does not have a REST call that has response_body yet"}},
	} {
		req := rest(tc.call, tc.body)
		m := c.Identify(req)
		f := &findings{}
		c.checkREST(f, c.operations[m.Op], req)
		for _, one := range f.list {
			if strings.Contains(one.Rule+one.At, marker) {
				t.Errorf("%s: a value is in %+v", name, one)
			}
		}
		same(t, name, f.list, tc.want...)
		if seen, _ := c.View(m.Op, req, nil); string(seen.Body) != tc.view {
			t.Errorf("%s: the view is %s", name, seen.Body)
		}
	}
	other := rest("GET /v1/nothing", "")
	if m, f := c.assemble(c.operations["yard.v1.Yard/Move"], other); m != nil || len(f) != 1 {
		t.Errorf("a call of nobody: %v, %v", m, f)
	}
	if m, f := c.assemble(c.operations["yard.v1.Yard/Move"], rest(update, "")); m != nil || len(f) != 1 {
		t.Errorf("a call of another method: %v, %v", m, f)
	}
	noJSON := rest(move, "{}")
	noJSON.Header.Set("Content-Type", "text/plain")
	f := &findings{}
	c.checkREST(f, c.operations["yard.v1.Yard/Move"], noJSON)
	same(t, "no word on JSON", f.list, "req.content-type header/content-type: is not JSON")
}

// JSON has the paths of a mask by their JSON names, and the library takes no * there.
// The report has the query beside the view, so what a field of type bytes has in it is legible there too.
func TestBytesInAQuery(t *testing.T) {
	c, _ := yardCodec(t)
	token := "gh" + "p_" + strings.Repeat("aB3", 12)
	for query, want := range map[string]string{
		"options.key=" + base64.URLEncoding.EncodeToString([]byte(token)) + "&yard=a%20b": "options.key=" + token + "&yard=a%20b",
		"options.key=_-8": "options.key=" + url.QueryEscape("[2 bytes that are no text]"), "yard=YQ&%24alt=json%3Benum-encoding%3Dint": "yard=YQ&%24alt=json%3Benum-encoding%3Dint", "options.more.key=YQ&x.y=YQ": "options.more.key=YQ&x.y=YQ", "": "",
	} {
		req := rest("GET /v1/trucks/a~b:move?"+query, "")
		if seen, _ := c.View("yard.v1.Yard/Move", req, nil); seen.RawQuery != want || req.RawQuery != query {
			t.Errorf("%s: got %s", query, seen.RawQuery)
		}
	}
}

// Over REST the bytes are base64 of either alphabet, in a body and in a query, also of a request that is no message.
func TestWhatBytesHoldOverREST(t *testing.T) {
	c, _ := yardCodec(t)
	const plain = "\xff\xfe a token?>"
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		in := encoding.EncodeToString([]byte(plain))
		for name, req := range map[string]*codec.Request{
			"a body":                   rest("POST /v1/trucks/a~b:move", `{"options": {"key": "`+in+`"}}`),
			"a body that does not fit": rest("POST /v1/trucks/a~b:move", `{"options": {"key": "`+in+`", "slow": 1}}`),
			"a query":                  rest("GET /v1/trucks/a~b:move?options.key="+url.QueryEscape(in), ""),
			"a query, and no message":  rest("POST /v1/trucks/a~b:move?options.key="+url.QueryEscape(in), "no JSON"),
		} {
			if seen, _ := c.View("yard.v1.Yard/Move", req, nil); !slices.Contains(seen.Held, plain) {
				t.Errorf("%s with %s: the fields hold %q", name, in, seen.Held)
			}
		}
	}
}

// A field can refer to a resource that no file declares, such as a location of Google. The paths of the method say then which
// names it takes, and a call over gRPC is told what one over REST is.
func TestNamesByThePath(t *testing.T) {
	c, _ := codecOf(t, protospec.File{Path: "ring.proto", Text: `syntax = "proto3";
package ring.v1;
import "google/api/annotations.proto";
import "google/api/resource.proto";
service Rings {
  rpc List(Ask) returns (Ring) { option (google.api.http) = { get: "/v1/{parent=projects/*/locations/*}/rings" additional_bindings { get: "/v1/{parent=folders/*}/rings" } }; }
  rpc Get(Ask) returns (Ring) { option (google.api.http) = { get: "/v1/{ring.name=projects/*/rings/*}" }; }
  rpc Find(Ask) returns (Ring) { option (google.api.http) = { get: "/v1/{parent=projects/*}:find" additional_bindings { get: "/v1:find" } }; }
  rpc Read(Ask) returns (Ring) { option (google.api.http) = { get: "/v1/{key}/files/{rest=**}" }; }
}
message Ring { option (google.api.resource) = { type: "ring.example.com/Ring" pattern: "projects/{project}/rings/{ring}" pattern: "rings/{ring}" }; string name = 1; }
message Ask { string parent = 1 [(google.api.resource_reference) = { type: "locations.example.com/Location" }]; Ring ring = 2; string key = 3; string rest = 4; int32 size = 5; }
`})
	const wrong = "req.body-invalid /parent: resource name"
	for _, tc := range []struct{ method, ask, want string }{
		{"List", `{"parent": "projects/a/locations/global"}`, ""},
		{"List", `{"parent": "projects/a/locations/-"}`, ""},
		{"List", `{"parent": "//ring.example.com/folders/7"}`, ""},
		{"List", `{"parent": "projects/a/global"}`, wrong},
		{"List", `{"parent": "projects/a"}`, wrong},
		{"List", `{"parent": "projects//locations/b"}`, wrong},
		{"List", `{"parent": "folders/7/locations/b"}`, wrong},
		{"List", `{}`, ""},
		{"Get", `{"ring": {"name": "rings/a"}}`, ""}, // its own message says how it is named
		{"Get", `{"ring": {"name": "a"}}`, "req.body-invalid /ring/name: resource name"},
		{"Find", `{"parent": "a"}`, ""}, // it can stand in the query, where nothing says how it looks
		{"Read", `{"key": "a/b", "rest": "c/d"}`, ""},
	} {
		id := "ring.v1.Rings/" + tc.method
		req := call(id, message(t, c, id, false, tc.ask))
		req.Header.Set("Authorization", "Bearer emu_a")
		if got := strings.Join(told(t, tc.ask, c.CheckRequest(req, c.Identify(req))), " "); got != tc.want {
			t.Errorf("%s of %s: got %q", tc.method, tc.ask, got)
		}
	}
}

func TestIsBytes(t *testing.T) {
	d := safeCodec(t).message("safe.v1.Secret")
	for path, want := range map[string]bool{"data": true, "wrapped": true, "inner.data": true, "inner": false, "wrapped.value": true, "name": false, "data.x": false, "more": false, "nothing": false} {
		if got := isBytes(d, path); got != want {
			t.Errorf("%s: %v", path, got)
		}
	}
}

func TestReadAMask(t *testing.T) {
	c := newCodec(t)
	for text, want := range map[string]string{"*": "*", "pageSize,crates.*.createTime": "pageSize,crates.*.createTime", "create_time": "createTime", "": ""} {
		m, broken := c.encode(c.message("depot.v1.ListCratesRequest"), map[string]any{"readMask": text})
		if broken != nil {
			t.Errorf("%s: %v", text, broken)
			continue
		}
		if v, ok := c.value(m, false); !ok || v.(map[string]any)["readMask"] != want {
			t.Errorf("%s: got %v", text, v)
		}
		paths := m.Get(m.Descriptor().Fields().ByName("read_mask")).Message()
		if list := paths.Get(paths.Descriptor().Fields().ByName("paths")).List(); text == "create_time" && list.Get(0).String() != text {
			t.Errorf("%s stands as %s", text, list.Get(0))
		}
	}
	if c.fits(dynamicpb.NewMessage(c.message("depot.v1.ListCratesRequest")), []byte(`{"readMask": "*", "parent": 1}`)) {
		t.Error("the rest of the message was not looked at")
	}
}
