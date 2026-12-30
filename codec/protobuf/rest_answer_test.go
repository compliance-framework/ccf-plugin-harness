package protobuf

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const crates = "GET /v1/depots/north/crates"

func restAnswer(status int, body string) *codec.Response {
	return &codec.Response{Status: status, Header: http.Header{"Content-Type": {"application/json; charset=UTF-8"}}, Body: []byte(body)}
}

func TestCheckRESTAnswer(t *testing.T) {
	c := newCodec(t)
	missing := func(change ...string) string {
		return strings.NewReplacer(change...).Replace(`{"error": {"code": 404, "message": "no", "status": "NOT_FOUND"}}`)
	}
	const envelope = "res.error-envelope "
	fault := func(status int, kind string, body string) *codec.Response {
		resp := restAnswer(status, body)
		resp.Header.Set(contract.FaultHeader, kind)
		return resp
	}
	const usedUp = `{"error": {"code": 429, "message": "", "status": "RESOURCE_EXHAUSTED"}}`
	for name, tc := range map[string]struct {
		resp *codec.Response
		want []string
	}{
		"a page":                       {restAnswer(200, `{"crates": [{"name": "depots/north/crates/a", "weight": "1", "state": 1}, {"state": "MOVING"}], "nextPageToken": "2"}`), nil},
		"nothing":                      {restAnswer(200, `{}`), nil},
		"an error":                     {restAnswer(404, missing()), nil},
		"with details":                 {restAnswer(404, missing(`"no"`, `"no", "details": [{"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "3s"}]`)), nil},
		"a budget that is used up":     {fault(429, "rate-limit", usedUp), nil},
		"without the word of a fault":  {restAnswer(429, usedUp), []string{"res.status-undeclared status: is not declared"}},
		"another good status":          {restAnswer(204, "{}"), []string{"res.status-undeclared status: is not declared"}},
		"no word on JSON":              {&codec.Response{Status: 200, Body: []byte("{}")}, []string{"res.content-type header/content-type: is not JSON"}},
		"no JSON":                      {restAnswer(200, marker), []string{"res.body-invalid body: " + notStrict}},
		"an error that is no JSON":     {restAnswer(404, marker), []string{"res.body-invalid body: " + notStrict}},
		"another value behind it":      {restAnswer(200, `{} {"bogus": "PLANTED"}`), []string{"res.body-invalid body: " + notStrict}},
		"something behind it":          {restAnswer(200, `{}garbage`), []string{"res.body-invalid body: " + notStrict}},
		"a name three times":           {restAnswer(200, `{"crates": [{"state": "STORED", "state": "NOTHING", "state": "MOVING"}]}`), []string{"res.body-invalid body: " + notStrict}},
		"a text that is not UTF-8":     {restAnswer(200, "{\"nextPageToken\": \"\xff\"}"), []string{"res.body-invalid body: " + notStrict}},
		"a field that there is not":    {restAnswer(200, `{"crates": [{}, {"colour": "PLANTED"}]}`), []string{"res.field-undeclared /crates/1/colour: is not declared by depot.v1.Crate"}},
		"another type":                 {restAnswer(200, `{"crates": [{"sealed": "PLANTED"}]}`), []string{"res.body-invalid /crates/0/sealed: is no bool"}},
		"no value of the enum":         {restAnswer(200, `{"crates": [{"state": "PLANTED"}]}`), []string{"res.body-invalid /crates/0/state: is no value of depot.v1.Crate.State"}},
		"a number that the enum lacks": {restAnswer(200, `{"crates": [{"state": 77}]}`), []string{"res.body-invalid /crates/0/state: enum"}},
		"no name of a crate":           {restAnswer(200, `{"crates": [{"name": "PLANTED"}]}`), []string{"res.body-invalid /crates/0/name: resource name"}},
		"a page that is too long":      {restAnswer(200, `{"crates": [{}, {}, {}]}`), []string{"res.pagination /crates: has more items than the page size"}},
		"a page that leads to itself":  {restAnswer(200, `{"nextPageToken": "1"}`), []string{"res.pagination /nextPageToken: leads to the same page"}},
		"a list":                       {restAnswer(200, `[]`), []string{"res.body-invalid body: is no depot.v1.ListCratesResponse"}},
		"an error without its frame":   {restAnswer(404, `{"message": "PLANTED"}`), []string{envelope + "body: is not an object with error and nothing else"}},
		"something beside it":          {restAnswer(404, `{"error": {"code": 404, "message": "", "status": "NOT_FOUND"}, "x": 1}`), []string{envelope + "body: is not an object with error and nothing else"}},
		"another code":                 {restAnswer(404, missing("404", "403")), []string{envelope + "/error/code: is not the status of the answer"}},
		"a code as a text":             {restAnswer(404, missing("404", `"404"`)), []string{envelope + "/error/code: is not the status of the answer"}},
		"no message":                   {restAnswer(404, missing(`"message": "no", `, "")), []string{envelope + "/error/message: is no text"}},
		"the name of another code":     {restAnswer(404, missing("NOT_FOUND", "ABORTED")), []string{envelope + "/error/status: is no code that has the status of the answer"}},
		"a name that there is not":     {restAnswer(404, missing("NOT_FOUND", marker)), []string{envelope + "/error/status: is no code that has the status of the answer"}},
		"a field too many":             {restAnswer(404, missing(`"no"`, `"no", "errors": []`)), []string{envelope + "/error/errors: is not declared"}},
		"details that are no list":     {restAnswer(404, missing(`"no"`, `"no", "details": "PLANTED"`)), []string{envelope + "/error/details: is no list"}},
		"details of nobody":            {restAnswer(404, missing(`"no"`, `"no", "details": [{"@type": "a/PLANTED"}]`)), []string{envelope + "/error/details/0: is none of the messages of google/rpc/error_details.proto or of the specification, with its type as @type"}},
		"details with a wrong name":    {restAnswer(404, missing(`"no"`, `"no", "details": [{"@type": "a/depot.v1.Crate", "name": "PLANTED"}]`)), []string{envelope + "/error/details/0/name: resource name"}},
	} {
		req := rest(crates+"?pageSize=2&pageToken=1", "")
		same(t, name, c.CheckResponse(req, c.Identify(req), tc.resp), tc.want...)
	}
	yard, _ := yardCodec(t)
	stream := rest("GET /v1/watch", "")
	same(t, "a stream", yard.CheckResponse(stream, yard.Identify(stream), restAnswer(200, "{}")), "res.body-invalid body: the harness does not have streams of answers over REST yet")
}

// One answer of a handler gives one view, whichever way the call came.
func TestSealOverBothWays(t *testing.T) {
	c := newCodec(t)
	page := []any{map[string]any{"crates": []any{map[string]any{"name": "depots/north/crates/a", "state": "MOVING", "sealed": false, "labels": map[string]any{"a": "<b>"}}}, "next_page_token": ""}}
	plain, numbers, call := rest(crates, ""), rest(crates+"?%24alt=json%3Benum-encoding%3Dint", ""), call(list, message(t, c, list, false, `{"parent": "depots/north"}`))
	view := func(req *codec.Request, status int, messages []any, more map[string]any) (string, *codec.Response) {
		t.Helper()
		resp, err := c.Seal(list, req, status, messages, more)
		if err != nil {
			t.Fatal(err)
		}
		same(t, "what was sealed", c.CheckResponse(req, c.Identify(req), resp))
		sent, seen := c.View(list, req, resp)
		if string(sent.Body) != `{"parent":"depots/north"}` || seen.Header.Get("Content-Type") != "application/json" {
			t.Errorf("the request has the view %s", sent.Body)
		}
		return http.StatusText(seen.Status) + " " + string(seen.Body), resp
	}
	for req, want := range map[*codec.Request]string{plain: `{"crates":[{"labels":{"a":"<b>"},"name":"depots/north/crates/a","state":"MOVING"}]}`, numbers: `{"crates":[{"labels":{"a":"<b>"},"name":"depots/north/crates/a","state":2}]}`} {
		got, resp := view(req, 200, page, nil)
		if string(resp.Body) != want || resp.Header.Get("Content-Type") != "application/json; charset=UTF-8" || resp.Trailer != nil {
			t.Errorf("got %s", resp.Body)
		}
		if over, _ := view(call, 200, page, nil); got != over {
			t.Errorf("over REST the view is\n%s\nand over gRPC\n%s", got, over)
		}
	}
	details := []any{map[string]any{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "X"}}
	for _, more := range []map[string]any{nil, {"message": "no", "code": "FAILED_PRECONDITION", "details": details}} {
		got, resp := view(plain, 400, nil, more)
		if over, _ := view(call, 400, nil, more); got != over || resp.Status != 400 {
			t.Errorf("over REST the view is\n%s\nand over gRPC\n%s", got, over)
		}
	}
	// Whoever asks for what is not in the scope learns it in the form of the call.
	if resp, err := c.Seal("", rest("GET /v1/x", ""), 501, nil, map[string]any{"message": "no"}); err != nil || resp.Status != 501 || string(resp.Body) != `{"error":{"code":501,"message":"no","status":"UNIMPLEMENTED"}}` {
		t.Errorf("got %+v, %v", resp, err)
	}
	if _, err := c.Seal(list, plain, 200, []any{map[string]any{"colour": 1}}, nil); err == nil || !strings.Contains(err.Error(), "is not declared by") {
		t.Errorf("a field of nobody: %v", err)
	}
	if _, err := c.Seal(getCrate, rest("GET /x", ""), 200, []any{map[string]any{"createTime": "2026-01-15T12:00:00Z", "size": nil}}, nil); err != nil {
		t.Error(err)
	}
	yard, _ := yardCodec(t)
	for _, path := range []string{"watch", "picture", "plate"} {
		req := rest("GET /v1/"+path, "")
		op := yard.Identify(req).Op
		_, err := yard.Seal(op, req, 200, []any{map[string]any{}}, nil)
		if _, ok := errors.AsType[*contract.NotBuiltError](err); !ok {
			t.Errorf("%s: got %v", path, err)
		}
		if _, seen := yard.View(op, req, restAnswer(200, "{}")); seen.Body != nil {
			t.Errorf("%s: a body that nobody looked at is shown", path)
		}
		if has, _ := yard.Fields(op, restAnswer(200, "{}")); has != nil {
			t.Errorf("%s: it has %v", path, has)
		}
	}
}

// The view of an answer that breaks the specification hides no credential either.
func TestRESTViewOfBytes(t *testing.T) {
	c, _ := yardCodec(t)
	token := "gh" + "p_" + strings.Repeat("aB3", 12)
	key := func(text string) string { return `{"@type":"x/yard.v1.Options","key":"` + text + `"}` }
	sent := key(base64.StdEncoding.EncodeToString([]byte(token)))
	for name, tc := range map[string][2]string{
		"a good one":                {`{"load":[` + sent + `]}`, `"key":"` + token + `"`},
		"a field that there is not": {`{"colour":"red","load":[` + sent + `]}`, `{"colour":"red","load":[` + key(token) + `]}`},
	} {
		if _, seen := c.View("yard.v1.Yard/Move", rest("GET /v1/trucks/a~b:move", ""), restAnswer(200, tc[0])); !strings.Contains(string(seen.Body), tc[1]) {
			t.Errorf("%s: got %s", name, seen.Body)
		}
	}
	const failed = `{"error":{"details":[%s,{"@type":"x/a.B","key":"YQ"},7]}}`
	if _, seen := c.View("yard.v1.Yard/Move", rest("GET /v1/trucks/a~b:move", ""), restAnswer(404, fmt.Sprintf(failed, sent))); string(seen.Body) != fmt.Sprintf(failed, key(token)) {
		t.Errorf("an error: got %s", seen.Body)
	}
	// The client gets the bytes themselves.
	resp, err := c.Seal("yard.v1.Yard/Move", rest("GET /v1/trucks/a~b:move", ""), 404, nil, map[string]any{"message": "no", "details": []any{map[string]any{"@type": "x/yard.v1.Options", "key": "YQ=="}}})
	if err != nil || !strings.Contains(string(resp.Body), `"key":"YQ=="`) {
		t.Errorf("what is sent: got %+v, %v", resp, err)
	}
}

func TestRESTViewAndFields(t *testing.T) {
	c := newCodec(t)
	for name, tc := range map[string]struct {
		resp *codec.Response
		want string
	}{
		"a field that there is not": {restAnswer(200, `{"colour": "red"}`), `{"colour":"red"}`},
		"an error":                  {restAnswer(404, ` {"error": {"code": 404}}`), `{"error":{"code":404}}`},
		"no JSON":                   {restAnswer(200, "<html>"), ""},
	} {
		if _, seen := c.View(list, rest(crates, ""), tc.resp); string(seen.Body) != tc.want || seen.Status != tc.resp.Status {
			t.Errorf("%s: got %d %s", name, seen.Status, seen.Body)
		}
	}
	const text = `{"crates": [{"name": "a", "state": "STORED"}], "nextPageToken": "x"}`
	has, lacks := c.Fields(list, restAnswer(200, text))
	overGRPC, lacksToo := c.Fields(list, answer(fine, message(t, c, list, true, text)))
	if joined(has) != joined(overGRPC) || joined(lacks) != joined(lacksToo) || len(has) == 0 {
		t.Errorf("has %v, lacks %v", has, lacks)
	}
	for name, resp := range map[string]*codec.Response{"an error": restAnswer(404, "{}"), "no JSON": restAnswer(200, "x"), "what does not fit": restAnswer(200, `{"colour": 1}`)} {
		if has, lacks := c.Fields(list, resp); has != nil || lacks != nil {
			t.Errorf("%s: %v, %v", name, has, lacks)
		}
	}
}
