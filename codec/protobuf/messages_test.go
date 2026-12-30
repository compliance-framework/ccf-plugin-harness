package protobuf

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

const (
	watch  = "depot.v1.Depot/WatchCrates"
	marker = "PLANTED"
)

func newCodec(t testing.TB) *Codec {
	t.Helper()
	c, err := New(depot(t), "depot")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// call is a request over gRPC with the frames of some messages.
func call(op string, messages ...[]byte) *codec.Request {
	req := &codec.Request{Method: http.MethodPost, Path: "/" + op, Header: http.Header{"Content-Type": {"application/grpc"}, "Te": {"trailers"}, "Authorization": {"Bearer emu_a"}}}
	for _, m := range messages {
		req.Body = grpcwire.Frame(req.Body, m)
	}
	return req
}

// message encodes JSON as the request or the answer of an operation.
func message(t testing.TB, c *Codec, op string, answer bool, text string) []byte {
	t.Helper()
	v, ok := parsed([]byte(text))
	if !ok {
		t.Fatalf("%s is no JSON", text)
	}
	d := c.operations[op].method.Input()
	if answer {
		d = c.operations[op].method.Output()
	}
	m, broken := c.encode(d, v)
	if broken != nil {
		t.Fatalf("%s: %+v", text, broken)
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func answer(trailers map[string]string, messages ...[]byte) *codec.Response {
	resp := &codec.Response{Status: 200, Header: http.Header{"Content-Type": {"application/grpc"}}, Trailer: http.Header{}}
	for name, v := range trailers {
		resp.Trailer.Set(name, v)
	}
	for _, m := range messages {
		resp.Body = grpcwire.Frame(resp.Body, m)
	}
	return resp
}

var fine = map[string]string{"Grpc-Status": "0"}

func TestViewOfARequest(t *testing.T) {
	c := newCodec(t)
	req := call(list, message(t, c, list, false, `{"parent": "depots/north", "page_size": 2, "state": "STORED", "readMask": "name,createTime"}`))
	seen, none := c.View(list, req, nil)
	if want := `{"pageSize":2,"parent":"depots/north","readMask":"name,createTime","state":"STORED"}`; string(seen.Body) != want || none != nil {
		t.Errorf("got %s, %v", seen.Body, none)
	}
	if seen.Header.Get("Content-Type") != "application/json" || seen.Path != req.Path || req.Header.Get("Content-Type") != "application/grpc" || len(req.Body) == 0 {
		t.Error("the header of the view, or the request itself, is wrong")
	}
	if seen, _ := c.View(list, call(list, nil), nil); string(seen.Body) != "{}" {
		t.Errorf("an empty message is %s", seen.Body)
	}
	packed := call(list)
	packed.Body = grpcwire.Frame(nil, zipped(message(t, c, list, false, `{"parent": "a"}`)))
	packed.Body[0] = 1
	packed.Header.Set("Grpc-Encoding", "gzip")
	if seen, _ := c.View(list, packed, nil); string(seen.Body) != `{"parent":"a"}` {
		t.Errorf("a compressed one is %s", seen.Body)
	}
	for name, change := range map[string]func(*codec.Request){
		"half a frame":            func(r *codec.Request) { r.Body = r.Body[:3] },
		"no message":              func(r *codec.Request) { r.Body = nil },
		"two messages":            func(r *codec.Request) { r.Body = append(r.Body, r.Body...) },
		"bytes that are no field": func(r *codec.Request) { r.Body = grpcwire.Frame(nil, []byte{0xff}) },
		"another encoding":        func(r *codec.Request) { r.Header.Set("Grpc-Encoding", "snappy") },
		"compressed, and no word": func(r *codec.Request) { r.Body = grpcwire.Frame(nil, zipped(nil)); r.Body[0] = 1 },
		"not compressed as said":  func(r *codec.Request) { r.Body[0] = 1; r.Header.Set("Grpc-Encoding", "gzip") },
	} {
		req := call(list, message(t, c, list, false, `{"parent": "depots/north"}`))
		change(req)
		if seen, _ := c.View(list, req, nil); seen.Body != nil {
			t.Errorf("%s: got %s", name, seen.Body)
		}
	}
}

func zipped(data []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	_, _ = w.Write(data)
	_ = w.Close()
	return out.Bytes()
}

func TestMessagesThatAreTooLarge(t *testing.T) {
	packed := zipped(make([]byte, 1000))
	if _, err := unpack(packed, 999); !errors.Is(err, errTooLarge) {
		t.Errorf("got %v", err)
	}
	if out, err := unpack(packed, 1000); err != nil || len(out) != 1000 {
		t.Errorf("got %d, %v", len(out), err)
	}
	c := newCodec(t)
	one := message(t, c, list, false, `{"parent": "depots/north"}`)
	body := grpcwire.Frame(grpcwire.Frame(nil, one), one)
	for limit, want := range map[int]error{2*len(one) - 1: errTooLarge, 2 * len(one): nil} {
		if _, err := c.readMessages(c.operations[list].method.Input(), nil, body, limit); !errors.Is(err, want) {
			t.Errorf("two with the limit %d: %v", limit, err)
		}
	}
}

func TestViewOfAnAnswer(t *testing.T) {
	c := newCodec(t)
	of := func(op string, resp *codec.Response) *codec.Response {
		_, seen := c.View(op, call(op), resp)
		return seen
	}
	got := of(getCrate, answer(fine, message(t, c, getCrate, true, `{"name": "a<b", "weight": "12345678901234567", "createTime": "2026-01-15T12:00:00Z", "labels": {"z": "1", "b": "2"}}`)))
	if want := `{"createTime":"2026-01-15T12:00:00Z","labels":{"b":"2","z":"1"},"name":"a<b","sealed":false,"state":"STATE_UNSPECIFIED","weight":"12345678901234567"}`; string(got.Body) != want || got.Status != 200 {
		t.Errorf("got %d %s", got.Status, got.Body)
	}
	event := message(t, c, watch, true, `{"crate": {"name": "x"}}`)
	if got := of(watch, answer(fine, event, event)); !strings.HasPrefix(string(got.Body), `[{"crate":{"labels":{},"name":"x"`) || strings.Count(string(got.Body), `"crate"`) != 2 {
		t.Errorf("a stream is %s", got.Body)
	}
	if got := of(watch, answer(fine)); string(got.Body) != "[]" {
		t.Errorf("an empty stream is %s", got.Body)
	}
	for name, tc := range map[string]struct {
		resp   *codec.Response
		status int
		body   string
	}{
		"an error":                     {answer(map[string]string{"Grpc-Status": "5", "Grpc-Message": "no 100%25"}), 404, `{"error":{"code":404,"message":"no 100%","status":"NOT_FOUND"}}`},
		"one in the header":            {&codec.Response{Status: 200, Header: http.Header{"Grpc-Status": {"16"}}}, 401, `{"error":{"code":401,"message":"","status":"UNAUTHENTICATED"}}`},
		"no status":                    {answer(nil, event), 500, ""},
		"in the header, and a body":    {&codec.Response{Status: 200, Header: http.Header{"Grpc-Status": {"0"}}, Body: grpcwire.Frame(nil, nil)}, 500, ""},
		"in the header, and a trailer": {&codec.Response{Status: 200, Header: http.Header{"Grpc-Status": {"0"}}, Trailer: http.Header{"Grpc-Message": {"x"}}}, 500, ""},
		"twice":                        {&codec.Response{Status: 200, Trailer: http.Header{"Grpc-Status": {"0", "5"}}}, 500, ""},
		"a status that is none":        {answer(map[string]string{"Grpc-Status": "x"}), 500, ""},
		"HTTP says it":                 {&codec.Response{Status: 503, Header: http.Header{}}, 503, ""},
		"two messages for one":         {answer(fine, nil, nil), 200, ""},
		"bytes that are nothing":       {answer(fine, []byte{0xff}), 200, ""},
	} {
		if got := of(getCrate, tc.resp); got.Status != tc.status || string(got.Body) != tc.body {
			t.Errorf("%s: got %d %s", name, got.Status, got.Body)
		}
	}
	// Details of an error, one of which has a type that nobody knows.
	info, err := c.failure(400, map[string]any{"message": "no", "details": []any{map[string]any{"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "3s"}}})
	if err != nil {
		t.Fatal(err)
	}
	info.Details = append(info.Details, &anypb.Any{TypeUrl: "type.googleapis.com/a.B", Value: []byte(marker)})
	got = of(getCrate, answer(map[string]string{"Grpc-Status": "9", "Grpc-Status-Details-Bin": base64.StdEncoding.EncodeToString(must(proto.Marshal(info)))}))
	if want := `{"error":{"code":400,"details":[{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"3s"},{"@type":"type.googleapis.com/a.B"}],"message":"","status":"FAILED_PRECONDITION"}}`; string(got.Body) != want {
		t.Errorf("got %s", got.Body)
	}
	if _, got := c.View("other.Service/Get", call("other.Service/Get"), answer(map[string]string{"Grpc-Status": "12"})); got.Status != 501 || !strings.Contains(string(got.Body), "UNIMPLEMENTED") {
		t.Errorf("an operation that nobody has: %d %s", got.Status, got.Body)
	}
}

func TestSealAndView(t *testing.T) {
	c := newCodec(t)
	crate := map[string]any{"name": "depots/north/crates/a", "state": "MOVING", "sealed": true, "fragile": false, "weight": json.Number("7"), "size": map[string]any{"width": 1, "height": 2}, "labels": map[string]any{}}
	page := []any{map[string]any{"crates": []any{crate}, "next_page_token": "t"}}
	resp, err := c.Seal(list, call(list), 200, page, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 || resp.Header.Get("Content-Type") != "application/grpc" || resp.Trailer.Get("Grpc-Status") != "0" || len(resp.Trailer) != 1 {
		t.Errorf("got %+v", resp)
	}
	_, seen := c.View(list, call(list), resp)
	if want := `{"crates":[{"fragile":false,"labels":{},"name":"depots/north/crates/a","sealed":true,"size":{"height":2,"width":1},"state":"MOVING","weight":"7"}],"nextPageToken":"t"}`; string(seen.Body) != want {
		t.Errorf("got %s", seen.Body)
	}
	if again, err := c.Seal(list, call(list), 200, page, nil); err != nil || !bytes.Equal(again.Body, resp.Body) {
		t.Errorf("the second time it has other bytes: %v", err)
	}
	stream, err := c.Seal(watch, call(watch), 503, []any{map[string]any{}, map[string]any{}}, map[string]any{"message": "ä"})
	if err != nil || stream.Trailer.Get("Grpc-Status") != "14" || stream.Trailer.Get("Grpc-Message") != "%C3%A4" {
		t.Errorf("a stream that ends with an error: %+v, %v", stream, err)
	}
	if frames, err := grpcwire.Unframe(stream.Body); err != nil || len(frames) != 2 {
		t.Errorf("it has %d messages, %v", len(frames), err)
	}
	resp, err = c.Seal("", call("a.B/C"), 400, nil, map[string]any{"message": "no", "code": "FAILED_PRECONDITION", "details": []any{
		map[string]any{"@type": "type.googleapis.com/google.rpc.BadRequest", "fieldViolations": []any{map[string]any{"field": "parent", "description": "is missing"}}},
		map[string]any{"@type": "type.googleapis.com/depot.v1.Crate", "name": "a"}}})
	if err != nil {
		t.Fatal(err)
	}
	details, err := base64.RawStdEncoding.DecodeString(resp.Trailer.Get("Grpc-Status-Details-Bin"))
	var whole statuspb.Status
	if err != nil || proto.Unmarshal(details, &whole) != nil || whole.GetCode() != 9 || whole.GetMessage() != "no" || len(whole.GetDetails()) != 2 || resp.Trailer.Get("Grpc-Status") != "9" || resp.Body != nil {
		t.Errorf("got %+v, %v", resp, err)
	}
}

func TestSealRefuses(t *testing.T) {
	c := newCodec(t)
	crate := func(name string, v any) []any {
		return []any{map[string]any{"crates": []any{map[string]any{}, map[string]any{name: v}}}}
	}
	empty := []any{map[string]any{}}
	type more = map[string]any
	for name, tc := range map[string]struct {
		op       string
		status   int
		messages []any
		more     more
		want     string
	}{
		"a name that nobody declares":  {list, 200, crate(marker, 1), nil, "/crates/1/*: is not declared by depot.v1.Crate"},
		"a wrong type":                 {list, 200, crate("name", 5), nil, "/crates/1/name: is no string"},
		"a number that is a text":      {list, 200, crate("weight", marker), nil, "/crates/1/weight: is no int64"},
		"no value of the enum":         {list, 200, crate("state", marker), nil, "/crates/1/state: is no value of depot.v1.Crate.State"},
		"a list that is none":          {list, 200, []any{map[string]any{"crates": marker}}, nil, "/crates: is no list"},
		"a map that is none":           {list, 200, crate("labels", marker), nil, "/crates/1/labels: is no object"},
		"a value in a map":             {list, 200, crate("labels", map[string]any{"a": "b", marker: 1}), nil, "/crates/1/labels/*: is no string"},
		"a time":                       {list, 200, crate("createTime", marker), nil, "/crates/1/createTime: is no google.protobuf.Timestamp"},
		"a message that is a text":     {list, 200, crate("size", marker), nil, "/crates/1/size: is no depot.v1.Crate.Size"},
		"no object":                    {list, 200, []any{marker}, nil, "the answer is no depot.v1.ListCratesResponse"},
		"a field by both of its names": {list, 200, []any{map[string]any{"nextPageToken": "", "next_page_token": ""}}, nil, "the answer does not fit depot.v1.ListCratesResponse"},
		"the second of a stream":       {watch, 200, []any{map[string]any{}, map[string]any{"time": marker}}, nil, "/1/time: is no google.protobuf.Timestamp"},
		"two messages":                 {list, 200, append(empty, empty...), nil, "answers with one message, and there are 2"},
		"none":                         {list, 200, nil, nil, "there are 0"},
		"another good status":          {list, 201, empty, nil, "the status 201 is neither"},
		"an operation of nobody":       {"a.B/C", 200, empty, nil, "nothing outside of the scope"},
		"a message beside an error":    {list, 404, empty, nil, "an error has no message beside it"},
		"no error, and a word on one":  {list, 200, empty, more{"message": marker}, "that is no error"},
		"a code that there is not":     {list, 400, nil, more{"code": marker}, "/code: is no code"},
		"OK as an error":               {list, 400, nil, more{"code": "OK"}, "/code: is no code"},
		"a code of another status":     {list, 404, nil, more{"code": "INTERNAL"}, "/code: is a code of the status 500, and the status is 404"},
		"a code of another one yet":    {list, 422, nil, more{"code": "NOT_FOUND"}, "/code: is a code of the status 404, and the status is 422, which is sent as 400"},
		"another word":                 {list, 400, nil, more{marker: "x"}, "/*: an error has message and code"},
		"a detail of no known type":    {list, 400, nil, more{"details": []any{more{"@type": "type.googleapis.com/a." + marker}}}, "/details/0: is none of the messages"},
		"what is no JSON":              {list, 200, []any{map[string]any{"crates": func() {}}}, nil, "the answer cannot be written as JSON"},
	} {
		resp, err := c.Seal(tc.op, call(tc.op), tc.status, tc.messages, tc.more)
		if err == nil || resp != nil {
			t.Errorf("%s: it was taken", name)
			continue
		}
		if text := said.Show(err.Error(), false); !strings.Contains(text, tc.want) || strings.Contains(text, marker) {
			t.Errorf("%s: got %s, want %s", name, text, tc.want)
		}
	}
}

// A status that gRPC has no code for is sent as the nearest one, so a code of that one goes with it.
func TestSealTakesACodeOfTheStatus(t *testing.T) {
	c := newCodec(t)
	for status, code := range map[int]string{400: "FAILED_PRECONDITION", 422: "OUT_OF_RANGE", 409: "ABORTED", 500: "DATA_LOSS", 403: "PERMISSION_DENIED"} {
		want, _ := grpcwire.CodeNamed(code)
		if resp, err := c.Seal(list, call(list), status, nil, map[string]any{"code": code}); err != nil || resp.Trailer.Get("Grpc-Status") != strconv.Itoa(int(want)) {
			t.Errorf("%d with %s: %+v, %v", status, code, resp, err)
		}
	}
}

// protobuf reads JSON more strictly than Go does.
func TestParsed(t *testing.T) {
	for text, want := range map[string]bool{
		`{"a": 1, "b": {"a": 1}, "c": [{"a": 1}, {"a": 2}, "a", "a"], "d": "a"}`: true, `{"a": "\"a\\", "\\": {}, "b": "\ud83d\ude00\n"}`: true, " 7 \n": true, `"a"`: true, `[]`: true,
		"": false, "{": false, `{} {}`: false, `{}x`: false, `1 2`: false,
		`{"a": 1, "a": 1}`: false, `{"a": 1, "\u0061": 1}`: false, `{"b": [], "c": {"a": {}, "b": [1, "x"], "a": 1}}`: false, `[{"a": "b", "b": 1, "a": 2}]`: false,
		"{\"a\": \"\xff\"}": false, "{\"\xff\": 1}": false, `{"a": "\ud800"}`: false, `{"a": "\ude00\ud83d"}`: false, `{"a": "\ud83dx\ude00"}`: false, `{"\ud800": 1}`: false,
		strings.Repeat("[", 1_000_000): false,
	} {
		if v, ok := parsed([]byte(text)); ok != want || !ok && v != nil {
			t.Errorf("%.80q: %v, %v", text, v, ok)
		}
	}
}

// All that does not fit is told, and not only the first.
func TestMisfits(t *testing.T) {
	c := newCodec(t)
	v := map[string]any{"name": 1, "colour": "red", "size": map[string]any{"width": "x", "depth": 1}, "labels": map[string]any{"a": 1}}
	_, broken := c.encode(c.message("depot.v1.Crate"), v)
	var got []string
	for _, m := range broken {
		f := m.finding()
		got = append(got, f.Kind+" "+f.At)
	}
	if want := []string{"res.field-undeclared /colour", "res.body-invalid /labels/a", "res.body-invalid /name", "res.field-undeclared /size/depth", "res.body-invalid /size/width"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	if (misfit{}).finding().At != "body" {
		t.Error("what stands nowhere is in the body")
	}
	if c.message("depot.v1.Depot") != nil || c.message("depot.v1.Nothing") != nil {
		t.Error("a message that there is not")
	}
	// The number of an enum is taken, also one that is not declared: the reference emulator has such a fault.
	m, broken := c.encode(c.message("depot.v1.Crate"), map[string]any{"state": 77})
	if want := protowire.AppendVarint(protowire.AppendTag(nil, 2, protowire.VarintType), 77); broken != nil || !bytes.Equal(want, must(proto.Marshal(m))) {
		t.Errorf("got %v", broken)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
