package protobuf

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"

	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
)

func TestCheckRequest(t *testing.T) {
	c := newCodec(t)
	ask := func(text string) *codec.Request { return call(list, message(t, c, list, false, text)) }
	north := `{"parent": "depots/north"}`
	with := func(text, name string, values ...string) *codec.Request {
		req := ask(text)
		req.Header[http.CanonicalHeaderKey(name)] = values
		return req
	}
	raw := func(extra ...byte) *codec.Request {
		return call(list, append(message(t, c, list, false, north), extra...))
	}
	for name, tc := range map[string]struct {
		req  *codec.Request
		want []string
	}{
		"all that there can be":      {ask(`{"parent": "depots/north", "pageSize": 5, "pageToken": "x", "state": "MOVING", "readMask": "crates.name,name,size.width,labels.a,nextPageToken"}`), nil},
		"with +proto":                {with(north, "Content-Type", "application/grpc+proto"), nil},
		"any depot":                  {ask(`{"parent": "depots/-"}`), nil},
		"a name with its service":    {ask(`{"parent": "//depot.example.com/depots/north"}`), nil},
		"a mask for everything":      {raw(inside(5, inside(1, []byte("*")))...), nil},
		"a mask below a list":        {raw(inside(5, inside(1, []byte("crates.*.create_time")))...), nil},
		"a mask that begins with *":  {raw(inside(5, inside(1, []byte("*.name")))...), []string{"req.body-invalid /readMask: field mask"}},
		"a timeout":                  {with(north, "Grpc-Timeout", "59999m"), nil},
		"routed":                     {with(`{"parent": "depots/north", "pageSize": 3, "state": "STORED"}`, "X-Goog-Request-Params", "parent=depots%2Fnorth&page_size=3", "state=STORED"), nil},
		"as identity":                {with(north, "Grpc-Encoding", "identity"), nil},
		"not POST":                   {func() *codec.Request { r := ask(north); r.Method = "PUT"; return r }(), []string{"req.content-type method: is not POST"}},
		"another media type":         {with(north, "Content-Type", "application/grpc+json"), []string{"req.content-type header/content-type: is not application/grpc"}},
		"none, on the path of gRPC":  {with(north, "Content-Type"), []string{"req.content-type header/content-type: is not application/grpc"}},
		"an encoding":                {with(north, "Grpc-Encoding", marker), []string{"req.content-type header/grpc-encoding: is an encoding that the harness does not read: it has gzip"}},
		"without te":                 {with(north, "Te"), []string{"req.header-missing header/te: is not trailers"}},
		"another te":                 {with(north, "Te", marker), []string{"req.header-missing header/te: is not trailers"}},
		"half a frame":               {func() *codec.Request { r := ask(north); r.Body = r.Body[:9]; return r }(), []string{"req.body-invalid body: is not made of whole messages"}},
		"no message":                 {call(list), []string{"req.body-invalid body: is not one message"}},
		"two":                        {call(list, nil, nil), []string{"req.body-invalid body: is not one message"}},
		"bytes that are no message":  {call(list, []byte{0xff, 0xff}), []string{"req.body-invalid body: has a message that cannot be read"}},
		"text that is not UTF-8":     {call(list, inside(1, []byte{0xff})), []string{"req.body-invalid body: has a message that cannot be read"}},
		"a field that there is not":  {raw(number(77, 4711)...), []string{"req.body-field-undeclared /#77: depot.v1.ListCratesRequest has no field 77"}},
		"a level further down":       {raw(inside(5, inside(9, []byte(marker)))...), []string{"req.body-field-undeclared /readMask/#9: google.protobuf.FieldMask has no field 9"}},
		"a number as a text":         {raw(inside(2, []byte(marker))...), []string{"req.body-invalid /pageSize: is not written as a int32"}},
		"nothing that is required":   {ask(`{"pageSize": 1}`), []string{"req.body-invalid /parent: required"}},
		"required, and empty":        {ask(`{"parent": ""}`), []string{"req.body-invalid /parent: required"}},
		"no value of the enum":       {raw(number(4, 77)...), []string{"req.body-invalid /state: enum"}},
		"no name of a depot":         {ask(`{"parent": "` + marker + `/north"}`), []string{"req.body-invalid /parent: resource name"}},
		"a name that is too long":    {ask(`{"parent": "depots/north/crates/a"}`), []string{"req.body-invalid /parent: resource name"}},
		"the name of another vendor": {ask(`{"parent": "//` + marker + `/depots/north"}`), []string{"req.body-invalid /parent: resource name"}},
		"a mask of nothing":          {ask(`{"parent": "depots/north", "readMask": "name,` + strings.ToLower(marker) + `"}`), []string{"req.body-invalid /readMask: field mask"}},
		"a mask below a text":        {ask(`{"parent": "depots/north", "readMask": "name.first"}`), []string{"req.body-invalid /readMask: field mask"}},
		"a mask with JSON's names":   {raw(inside(5, inside(1, []byte("createTime")))...), []string{"req.body-invalid /readMask: field mask"}},
		"a timeout without a unit":   {with(north, "Grpc-Timeout", "12"), []string{"req.param-invalid header/grpc-timeout: is no timeout of gRPC"}},
		"a timeout that is too long": {with(north, "Grpc-Timeout", "123456789m"), []string{"req.param-invalid header/grpc-timeout: is no timeout of gRPC"}},
		"two timeouts":               {with(north, "Grpc-Timeout", "1S", "2S"), []string{"req.param-invalid header/grpc-timeout: is no timeout of gRPC"}},
		"routed elsewhere":           {with(north, "X-Goog-Request-Params", "parent="+marker), []string{"req.param-invalid header/x-goog-request-params: has another value than the request"}},
		"routed twice":               {with(north, "X-Goog-Request-Params", "parent=depots/north&parent="+marker), []string{"req.param-invalid header/x-goog-request-params: has another value than the request"}},
		"routed by nothing":          {with(north, "X-Goog-Request-Params", marker+"=1"), []string{"req.param-invalid header/x-goog-request-params: names no field of the request that has one value"}},
		"routed by a message":        {with(north, "X-Goog-Request-Params", "read_mask=1"), []string{"req.param-invalid header/x-goog-request-params: names no field of the request that has one value"}},
		"routed by nonsense":         {with(north, "X-Goog-Request-Params", "%zz"), []string{"req.param-invalid header/x-goog-request-params: is not made of names and values"}},
		"no credential":              {with(north, "Authorization"), []string{"req.auth-shape header/authorization: is missing"}},
	} {
		same(t, name, c.CheckRequest(tc.req, c.Identify(tc.req)), tc.want...)
	}
	orders, _ := orderCodec(t)
	req := call(getOrder, append(message(t, orders, getOrder, false, `{"text": "a", "raw": "YQ", "list": [0], "item": {"size": 1}, "maybe": false}`), inside(7, append(number(1, 7), number(3, 7)...))...))
	same(t, "an entry of a map", orders.CheckRequest(req, codec.Match{Op: getOrder, Status: codec.Scoped}), "req.body-invalid /counts/*: has a key that is not written as a string", "req.body-field-undeclared /counts/*/#3: an entry of a map has no field 3")
	if got := c.CheckRequest(call(list), codec.Match{Op: "depot.v1.Depot/Load"}); got != nil {
		t.Errorf("what is not in the scope: %v", got)
	}
}

func TestCheckResponse(t *testing.T) {
	c := newCodec(t)
	page := func(text string) []byte { return message(t, c, list, true, text) }
	good := page(`{"crates": [{"name": "depots/north/crates/a", "state": "STORED"}, {"name": "depots/north/crates/b", "size": {"width": 1}}], "nextPageToken": "2"}`)
	asked := message(t, c, list, false, `{"parent": "depots/north", "pageSize": 2, "pageToken": "1"}`)
	with := func(resp *codec.Response, name string, values ...string) *codec.Response {
		resp.Header[http.CanonicalHeaderKey(name)] = values
		return resp
	}
	failed := func(code string, fault string) *codec.Response {
		return with(answer(map[string]string{"Grpc-Status": code}), contract.FaultHeader, fault)
	}
	details := func(code int32, message string, list ...*anypb.Any) *codec.Response {
		data := must(proto.Marshal(&statuspb.Status{Code: code, Message: message, Details: list}))
		return answer(map[string]string{"Grpc-Status": "5", "Grpc-Message": "no", "Grpc-Status-Details-Bin": base64.RawStdEncoding.EncodeToString(data)})
	}
	detail := func(kind string, data []byte) *anypb.Any {
		return &anypb.Any{TypeUrl: "type.googleapis.com/" + kind, Value: data}
	}
	crate := func(data []byte) *codec.Response { return answer(fine, inside(1, data)) }
	packed := func(message []byte) *codec.Response {
		resp := with(answer(fine, zipped(message)), "Grpc-Encoding", "gzip")
		resp.Body[0] = 1
		return resp
	}
	const inDetails = "res.error-envelope trailer/grpc-status-details-bin"
	for name, tc := range map[string]struct {
		op   string
		resp *codec.Response
		want []string
	}{
		"a page":                       {list, answer(fine, good), nil},
		"an empty page":                {list, answer(fine, nil), nil},
		"a stream":                     {watch, answer(fine, nil, nil, nil), nil},
		"a stream of nothing":          {watch, answer(fine), nil},
		"a stream that breaks off":     {watch, answer(map[string]string{"Grpc-Status": "5"}, nil), nil},
		"an error of the plan":         {list, answer(map[string]string{"Grpc-Status": "7", "Grpc-Message": "no"}), nil},
		"an error with details":        {list, details(5, "no", detail("google.rpc.RetryInfo", nil), detail("depot.v1.Crate", nil)), nil},
		"a budget that is used up":     {list, failed("8", "rate-limit"), nil},
		"a server that fails":          {list, failed("14", "server-error"), nil},
		"no grpc-status":               {list, answer(nil, good), []string{"res.header-missing trailer/grpc-status: is missing or there twice, or no number from 0 to 16"}},
		"one that is no number":        {list, answer(map[string]string{"Grpc-Status": marker}, good), []string{"res.header-missing trailer/grpc-status: is missing or there twice, or no number from 0 to 16"}},
		"one that is too large":        {list, answer(map[string]string{"Grpc-Status": "17"}), []string{"res.header-missing trailer/grpc-status: is missing or there twice, or no number from 0 to 16"}},
		"two of them":                  {list, &codec.Response{Status: 200, Header: answer(nil).Header, Trailer: http.Header{"Grpc-Status": {"0", "5"}}, Body: answer(nil, good).Body}, []string{"res.header-missing trailer/grpc-status: is missing or there twice, or no number from 0 to 16"}},
		"one before the message":       {list, with(answer(nil, good), "Grpc-Status", "0"), []string{"res.header-missing trailer/grpc-status: is missing or there twice, or no number from 0 to 16"}},
		"one without a message":        {list, with(answer(nil), "Grpc-Status", "7"), nil},
		"an entry of a map":            {list, crate(inside(7, number(2, 7))), []string{"res.body-invalid /crates/0/labels/*: is not written as a string"}},
		"an entry of one, compressed":  {list, packed(inside(1, inside(7, number(3, 7)))), []string{"res.field-undeclared /crates/0/labels/*/#3: an entry of a map has no field 3"}},
		"one in a stream":              {watch, answer(fine, nil, inside(1, inside(7, number(2, 7)))), []string{"res.body-invalid /1/crate/labels/*: is not written as a string"}},
		"an entry in a detail":         {list, details(5, "no", detail("depot.v1.Crate", inside(7, number(2, 7)))), []string{inDetails + "/details/0/labels/*: is not written as a string"}},
		"an error of nobody":           {list, answer(map[string]string{"Grpc-Status": "6"}), []string{"res.status-undeclared trailer/grpc-status: is not declared"}},
		"a budget without the fault":   {list, failed("8", ""), []string{"res.status-undeclared trailer/grpc-status: is not declared"}},
		"a fault with another status":  {list, failed("6", "rate-limit"), []string{"res.status-undeclared trailer/grpc-status: is not declared"}},
		"a server that says ABORTED":   {list, failed("10", "server-error"), []string{"res.status-undeclared trailer/grpc-status: is not declared"}},
		"a fault that is not in scope": {list, failed("14", "disconnect"), []string{"res.status-undeclared trailer/grpc-status: is not declared"}},
		"a status of HTTP":             {list, &codec.Response{Status: 503}, []string{"res.status-undeclared status: is not 200, which every answer of gRPC has"}},
		"another media type":           {list, with(answer(fine, good), "Content-Type", "application/json"), []string{"res.content-type header/content-type: is not application/grpc"}},
		"another encoding":             {list, with(answer(fine, good), "Grpc-Encoding", marker), []string{"res.content-type header/grpc-encoding: is an encoding that the harness does not read: it has gzip"}},
		"two messages":                 {list, answer(fine, good, nil), []string{"res.body-invalid body: is not one message"}},
		"none":                         {list, answer(fine), []string{"res.body-invalid body: is not one message"}},
		"one beside an error":          {list, answer(map[string]string{"Grpc-Status": "5"}, good), []string{"res.body-invalid body: an error has no message beside it"}},
		"bytes that are no message":    {list, answer(fine, []byte{0xff}), []string{"res.body-invalid body: has a message that cannot be read"}},
		"a field that there is not":    {list, crate(number(77, 1)), []string{"res.field-undeclared /crates/0/#77: depot.v1.Crate has no field 77"}},
		"the same one in every item":   {list, answer(fine, append(inside(1, number(77, 1)), inside(1, number(77, 1))...)), []string{"res.field-undeclared /crates/0/#77: depot.v1.Crate has no field 77"}},
		"no value of the enum":         {list, crate(number(2, 77)), []string{"res.body-invalid /crates/0/state: enum"}},
		"no name of a crate":           {list, crate(inside(1, []byte(marker))), []string{"res.body-invalid /crates/0/name: resource name"}},
		"text that is not UTF-8":       {list, crate(inside(1, []byte{0xff})), []string{"res.body-invalid body: has a message that cannot be read"}},
		"a time that no clock has":     {list, crate(inside(8, number(1, 1<<50))), []string{"res.body-invalid /crates/0/createTime: has a value that has no form in JSON"}},
		"the second of a stream":       {watch, answer(fine, nil, inside(1, number(2, 77))), []string{"res.body-invalid /1/crate/state: enum"}},
		"details that are none":        {list, answer(map[string]string{"Grpc-Status": "5", "Grpc-Status-Details-Bin": marker + "!"}), []string{inDetails + ": is no google.rpc.Status"}},
		"with another code":            {list, details(7, "no"), []string{inDetails + ": has another code than grpc-status"}},
		"with another message":         {list, details(5, marker), []string{inDetails + ": has another message than grpc-message"}},
		"with a type of nobody":        {list, details(5, "no", detail(marker, nil)), []string{inDetails + "/details/0: has a message of a type that the specification does not have"}},
		"with bytes that are nothing":  {list, details(5, "no", detail("google.rpc.RetryInfo", []byte{0xff})), []string{inDetails + "/details/0: has a message that cannot be read"}},
		"with a field too many":        {list, details(5, "no", detail("google.rpc.RetryInfo", number(77, 1))), []string{inDetails + "/details/0/#77: google.rpc.RetryInfo has no field 77"}},
		"more items than asked for":    {list, crate(nil), nil},
		"a page that is too long":      {list, answer(fine, append(append(inside(1, nil), inside(1, nil)...), inside(1, nil)...)), []string{"res.pagination /crates: has more items than the page size"}},
		"a page that leads to itself":  {list, answer(fine, page(`{"nextPageToken": "1"}`)), []string{"res.pagination /nextPageToken: leads to the same page"}},
	} {
		req := call(tc.op, asked)
		if tc.op == watch {
			req = call(watch, message(t, c, watch, false, `{"parent": "depots/north"}`))
		}
		same(t, name, c.CheckResponse(req, c.Identify(req), tc.resp), tc.want...)
	}
	// Without a page size and without a token there is nothing to compare with.
	req := call(list, message(t, c, list, false, `{"parent": "depots/north"}`))
	same(t, "nothing was asked for", c.CheckResponse(req, c.Identify(req), answer(fine, good)))
	same(t, "the first page is the last", c.CheckResponse(req, c.Identify(req), answer(fine, nil)))
	// Without a status there is nothing to compare the details with.
	lost := details(5, "no")
	lost.Trailer.Del("Grpc-Status")
	same(t, "details alone", c.CheckResponse(req, c.Identify(req), lost), "res.header-missing trailer/grpc-status: is missing or there twice, or no number from 0 to 16")
	// The word of an emulator that it played a fault counts only when the scope has the fault.
	c.faults = nil
	for code, fault := range map[string]string{"8": "rate-limit", "14": "server-error"} {
		same(t, fault, c.CheckResponse(req, c.Identify(req), failed(code, fault)), "res.status-undeclared trailer/grpc-status: is not declared")
	}
	if got := c.CheckResponse(req, codec.Match{Op: "depot.v1.Depot/Load"}, answer(nil)); got != nil {
		t.Errorf("what is not in the scope: %v", got)
	}
}

func TestNextPage(t *testing.T) {
	c := newCodec(t)
	for text, want := range map[string]bool{`{"parent": "a"}`: false, `{"parent": "a", "pageToken": "2"}`: true} {
		if req := call(list, message(t, c, list, false, text)); c.Identify(req).NextPage != want {
			t.Errorf("%s: not %v", text, want)
		}
	}
	for name, req := range map[string]*codec.Request{"no body": call(list), "a body that cannot be read": {Path: "/" + list, Body: []byte(marker)}, "no pages": call(getCrate, nil)} {
		if c.Identify(req).NextPage {
			t.Errorf("%s: asks for the next page", name)
		}
	}
}

// What has a view without a body has a finding, and nothing panics.
func FuzzChecks(f *testing.F) {
	c := newCodec(f)
	f.Add([]byte{}, "0", "", "")
	f.Add(message(f, c, list, false, `{"parent": "depots/north", "pageSize": 2, "readMask": "name"}`), "0", "gzip", "CAU")
	f.Add(message(f, c, list, true, `{"crates": [{"labels": {"a": "b"}, "createTime": "2026-01-15T12:00:00Z"}], "nextPageToken": "2"}`), "5", "", "!")
	f.Add([]byte(`{"crates": [{"name": "a", "weight": "1"}], "nextPageToken": "x"}`), "0", "north", "readMask=*&pageSize=1&$alt=json")
	f.Add([]byte(`{"error": {"code": 404, "message": "", "status": "NOT_FOUND", "details": [{"@type": "a/google.rpc.RetryInfo"}]}}`), "0", "a", "state=1")
	f.Fuzz(func(t *testing.T, data []byte, status, encoding, details string) {
		for _, address := range []string{"GET /v1/depots/north/crates?" + details, "GET /v1/depots/" + encoding + "/crates?pageToken=" + status} {
			req := rest(address, "")
			if m := c.Identify(req); m.Op != "" {
				req.Body = data
				resp := &codec.Response{Status: 200 + 204*(len(data)%2), Header: req.Header, Body: data}
				sent, came := c.CheckRequest(req, m), c.CheckResponse(req, m, resp)
				if seenReq, seenResp := c.View(m.Op, req, resp); seenReq.Body == nil && len(sent) == 0 || seenResp.Body == nil && len(came) == 0 {
					t.Error("over REST there is no view and no finding")
				}
				c.Fields(m.Op, resp)
			}
		}
		for _, body := range [][]byte{data, grpcwire.Frame(nil, data)} {
			for _, op := range []string{list, watch} {
				req := call(op)
				req.Body = body
				req.Header.Set("Grpc-Encoding", encoding)
				req.Header.Set("X-Goog-Request-Params", details)
				resp := answer(map[string]string{"Grpc-Status": status, "Grpc-Status-Details-Bin": details})
				resp.Body = body
				resp.Header.Set("Grpc-Encoding", encoding)
				m := c.Identify(req)
				sent, came := c.CheckRequest(req, m), c.CheckResponse(req, m, resp)
				seenReq, seenResp := c.View(op, req, resp)
				if seenReq.Body == nil && len(sent) == 0 || seenResp.Body == nil && len(came) == 0 {
					t.Error("there is no view and no finding")
				}
				_ = fmt.Sprint(sent, came)
			}
		}
	})
}

// A method that says itself how its calls are routed has names of its own in the header.
func TestOwnRouting(t *testing.T) {
	c, spec := yardCodec(t)
	for op, want := range map[string][]string{"Move": nil, "UpdateTruck": {"req.param-invalid header/x-goog-request-params: names no field of the request that has one value"}} {
		method := spec.Method("yard.v1.Yard/" + op)
		f := &findings{}
		f.routed(method, map[string][]string{routedBy: {"lane_id=a"}}, dynamicpb.NewMessage(method.Input()))
		same(t, op, f.list, want...)
	}
	truck, broken := c.encode(c.message("yard.v1.UpdateTruckRequest"), map[string]any{"truck": map[string]any{"id": "a", "full": true}})
	if broken != nil {
		t.Fatal(broken)
	}
	for path, want := range map[string]string{"truck.id": "a", "truck.full": "true", "truck.name": ""} {
		if got, ok := plainValue(truck, path); !ok || got[0] != want {
			t.Errorf("%s: got %q, %v", path, got, ok)
		}
	}
	for _, path := range []string{"truck", "truck.id.x", "truck.behind", "truck.load", "x"} {
		if got, ok := plainValue(truck, path); ok {
			t.Errorf("%s: got %q", path, got)
		}
	}
}
