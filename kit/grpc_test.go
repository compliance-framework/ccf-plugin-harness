package kit

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	refclient "github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/client"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

const (
	getCrate    = "depot.v1.Depot/GetCrate"
	listCrates  = "depot.v1.Depot/ListCrates"
	watchCrates = "depot.v1.Depot/WatchCrates"
	openCrate   = "depots/north/crates/open"
)

// depotWith is the contract of the reference emulator for gRPC with more files, or others.
func depotWith(t *testing.T, files map[string]string) fs.FS {
	t.Helper()
	out := fstest.MapFS{}
	err := fs.WalkDir(refgrpc.Contract, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(refgrpc.Contract, name)
		out[name] = &fstest.MapFile{Data: data}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range files {
		out[name] = &fstest.MapFile{Data: []byte(text)}
	}
	return out
}

// depot is an emulator that speaks gRPC, and what it logs.
type depot struct {
	*Server
	*refclient.Client
	conn *grpc.ClientConn
	log  *strings.Builder
}

func newDepot(t *testing.T, files map[string]string, options ...Option) *depot {
	t.Helper()
	d := &depot{log: &strings.Builder{}}
	var err error
	if d.Server, err = New(depotWith(t, files), append([]Option{WithLog(func(line string) { d.log.WriteString(line + "\n") })}, options...)...); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	server.Config = d.HTTP()
	server.Start()
	t.Cleanup(server.Close)
	d.conn, err = grpc.NewClient(server.Listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.conn.Close() })
	if d.Client, err = refclient.New(d.conn); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *depot) context(t *testing.T) context.Context {
	return metadata.AppendToOutgoingContext(t.Context(), "authorization", "Bearer "+d.Creds().Bearer)
}

// get makes a handler of GetCrate, and calls it.
func (d *depot) get(t *testing.T, h Handler) (refclient.Object, error) {
	t.Helper()
	d.handlers[getCrate] = nil
	d.Handle(getCrate, h)
	return d.Call(d.context(t), "GetCrate", refclient.Object{"name": openCrate})
}

func crate(r *Request) (*Response, error) {
	name, _ := r.Body["name"].(string)
	found, ok := r.Store.Get("crate", name)
	if !ok {
		return nil, NotFound()
	}
	return JSON(200, found), nil
}

func TestMessages(t *testing.T) {
	d := newDepot(t, nil)
	d.Handle(getCrate, crate)
	got, err := d.Call(d.context(t), "GetCrate", refclient.Object{"name": openCrate})
	if err != nil || got["weight"] != "1200" || got["state"] != "MOVING" || got["fragile"] != false {
		t.Errorf("got %v %v", got, err)
	}
	if _, ok := got["sealed"]; ok {
		t.Error("a field without presence is there with its default value")
	}
	_, err = d.Call(d.context(t), "GetCrate", refclient.Object{"name": "depots/north/crates/none"})
	if status.Code(err) != codes.NotFound || status.Convert(err).Message() != "Not Found" {
		t.Errorf("got %v", err)
	}
}

func TestList(t *testing.T) {
	d := newDepot(t, nil)
	var asked []*Request
	d.Handle(listCrates, func(r *Request) (*Response, error) {
		asked = append(asked, r)
		return List(r, "crates", r.Store.List("crate", r.Body["parent"].(string)))
	})
	var names []string
	request, pages := refclient.Object{"parent": "depots/north", "pageSize": 2}, 0
	for {
		got, err := d.Call(d.context(t), "ListCrates", request)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, one := range got["crates"].([]any) {
			names = append(names, strings.TrimPrefix(one.(refclient.Object)["name"].(string), "depots/north/crates/"))
		}
		if got["nextPageToken"] == nil {
			break
		}
		request["pageToken"] = got["nextPageToken"]
	}
	if pages != 3 || strings.Join(names, " ") != "open c-1 c-2 c-3 c-4" {
		t.Errorf("%d pages with %v", pages, names)
	}
	if got, err := d.Call(d.context(t), "ListCrates", refclient.Object{"parent": "depots/north"}); err != nil || len(got["crates"].([]any)) != 5 || got["nextPageToken"] != nil {
		t.Errorf("without a size: %v %v", got, err)
	}
	if got, err := d.Call(d.context(t), "ListCrates", refclient.Object{"parent": "depots/south", "state": "STORED"}); err != nil || len(got) != 0 {
		t.Errorf("an empty list: %v %v", got, err)
	}
	last := asked[len(asked)-1]
	if want := (Object{"parent": "depots/south", "state": "STORED"}); !reflect.DeepEqual(last.Body, want) || len(last.Path)+len(last.Query) != 0 {
		t.Errorf("the handler sees %v, %v and %v", last.Body, last.Path, last.Query)
	}
	_, err := d.Call(d.context(t), "ListCrates", refclient.Object{"parent": "depots/north", "pageToken": "made-up"})
	if got := fieldsOf(err); status.Code(err) != codes.InvalidArgument || got != "pageToken: invalid" {
		t.Errorf("a token that nobody gave: %v with %s", err, got)
	}
}

// fieldsOf reads the BadRequest of an error.
func fieldsOf(err error) string {
	var out []string
	for _, one := range status.Convert(err).Details() {
		if bad, ok := one.(*errdetails.BadRequest); ok {
			for _, v := range bad.GetFieldViolations() {
				out = append(out, v.GetField()+": "+v.GetDescription())
			}
		}
	}
	return strings.Join(out, ", ")
}

func TestStream(t *testing.T) {
	d := newDepot(t, nil)
	d.Handle(watchCrates, func(r *Request) (*Response, error) {
		var events []Object
		for _, one := range r.Store.List("crate", r.Body["parent"].(string)) {
			events = append(events, Object{"crate": one, "time": one["createTime"]})
		}
		return Stream(events...), nil
	})
	for parent, want := range map[string]int{"depots/north": 5, "depots/south": 0} {
		got, err := d.Stream(d.context(t), "WatchCrates", refclient.Object{"parent": parent})
		if err != nil || len(got) != want {
			t.Errorf("%s: %v %v", parent, got, err)
		}
	}
}

// What cannot be sent is a fault of the emulator, and the log says where. It holds no value.
func TestAnAnswerThatIsNoMessage(t *testing.T) {
	d := newDepot(t, nil)
	for name, tc := range map[string]struct {
		h    Handler
		word string // of the header, which has the field too when the message cannot hold it
		log  string
	}{
		"an undeclared name":  {func(*Request) (*Response, error) { return JSON(200, Object{"size": Object{"colour": "secret"}}), nil }, "message", "/size/*: is not declared by depot.v1.Crate.Size"},
		"a wrong type":        {func(*Request) (*Response, error) { return JSON(200, Object{"sealed": "secret"}), nil }, "message", "/sealed: is no bool"},
		"no object":           {func(*Request) (*Response, error) { return JSON(200, []string{"secret"}), nil }, "no-json", "a message is made of a JSON object"},
		"nothing in it":       {func(*Request) (*Response, error) { return JSON(200, nil), nil }, "no-json", "a message is made of a JSON object"},
		"Raw":                 {func(*Request) (*Response, error) { return Raw(200, "text/plain", []byte("secret")), nil }, "raw-body", "Raw does not go with"},
		"another status":      {func(*Request) (*Response, error) { return JSON(404, Object{}), nil }, "status", "an error is made with"},
		"a stream":            {func(*Request) (*Response, error) { return Stream(), nil }, "stream", "gives one message"},
		"no answer":           {func(*Request) (*Response, error) { return nil, nil }, "no-answer", "gives no answer"},
		"an error of its own": {func(*Request) (*Response, error) { return nil, errors.New("secret") }, "error", "fails: [value]"},
		"no such code":        {func(*Request) (*Response, error) { return nil, Code("NOTHING", "") }, "error", "fails: [value]"},
		"no error":            {func(*Request) (*Response, error) { return nil, Code("OK", "") }, "error", "fails: [value]"},
		"no such detail":      {func(*Request) (*Response, error) { return nil, Code("ABORTED", "x", Object{"@type": "secret"}) }, "details", "/details/0: "},
		"a panic":             {func(*Request) (*Response, error) { panic("secret") }, "panic", "panics at"},
	} {
		d.log.Reset()
		var header metadata.MD
		d.handlers[getCrate] = nil
		d.Handle(getCrate, tc.h)
		_, err := d.Call(d.context(t), "GetCrate", refclient.Object{"name": openCrate}, grpc.Trailer(&header))
		if status.Code(err) != codes.Internal || status.Convert(err).Message() != "Server Error" {
			t.Errorf("%s: got %v", name, err)
		}
		if got := strings.Join(header.Get(contract.ErrorHeader), ""); !strings.HasPrefix(got, tc.word+" at kit/grpc_test.go:") || strings.HasSuffix(got, ": "+tc.log) != (tc.word == "message") {
			t.Errorf("%s: the header is %q", name, got)
		}
		if got := d.log.String(); !strings.Contains(got, tc.log) || strings.Contains(got, "secret") || strings.Contains(got, "colour") {
			t.Errorf("%s: the log is %s", name, got)
		}
	}
	d.level = report.Debug
	d.log.Reset()
	if _, err := d.get(t, func(*Request) (*Response, error) { return JSON(200, Object{"colour": "red"}), nil }); err == nil || !strings.Contains(d.log.String(), "/colour: is not declared") {
		t.Errorf("at debug the log is %s", d.log)
	}
	d.Handle(watchCrates, crate)
	if _, err := d.Stream(d.context(t), "WatchCrates", refclient.Object{"parent": "depots/north"}); status.Code(err) != codes.NotFound {
		t.Errorf("an error of a stream: %v", err)
	}
	d.handlers[watchCrates] = func(*Request) (*Response, error) { return JSON(200, Object{}), nil }
	if _, err := d.Stream(d.context(t), "WatchCrates", refclient.Object{"parent": "depots/north"}); status.Code(err) != codes.Internal || !strings.Contains(d.log.String(), "answer with Stream") {
		t.Errorf("one message for a stream: %v", err)
	}
}

func TestErrors(t *testing.T) {
	d := newDepot(t, nil)
	for _, tc := range []struct {
		err     error
		code    codes.Code
		message string
	}{
		{NotFound(), codes.NotFound, "Not Found"},
		{Forbidden(), codes.PermissionDenied, "Forbidden"},
		{Status(409, "Größe 100%"), codes.AlreadyExists, "Größe 100%"},
		{Code("FAILED_PRECONDITION", "not now"), codes.FailedPrecondition, "not now"},
		{Status(http.StatusRequestEntityTooLarge, "The request is too large"), codes.ResourceExhausted, "The request is too large"},
		{Unprocessable("size.width", "is too large"), codes.InvalidArgument, "Validation Failed"},
	} {
		_, err := d.get(t, func(*Request) (*Response, error) { return nil, tc.err })
		if status.Code(err) != tc.code || status.Convert(err).Message() != tc.message {
			t.Errorf("%v: got %v", tc.err, err)
		}
		if bad := fieldsOf(err); (bad == "size.width: is too large") != (tc.code == codes.InvalidArgument) {
			t.Errorf("%v: the fields are %q", tc.err, bad)
		}
	}
	_, err := d.get(t, func(*Request) (*Response, error) {
		return nil, Code("ABORTED", "again", Object{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "BUSY", "domain": "depot.example.com"})
	})
	if details := status.Convert(err).Details(); len(details) != 1 || details[0].(*errdetails.ErrorInfo).GetReason() != "BUSY" {
		t.Errorf("the details are %v", details)
	}
}

// A handler sees no request that breaks the specification, but for a field that the message does not have.
func TestRequestsThatBreakTheSpecification(t *testing.T) {
	d := newDepot(t, nil)
	seen := 0
	d.Handle(listCrates, func(r *Request) (*Response, error) {
		if seen++; len(r.Query)+len(r.Path) > 0 {
			t.Errorf("the handler can tell how the call came: %v %v", r.Query, r.Path)
		}
		return JSON(200, Object{}), nil
	})
	for want, request := range map[string]refclient.Object{
		"parent: required":      {},
		"parent: resource name": {"parent": "north"},
		"state: enum":           {"parent": "depots/north", "state": 9},
		"readMask: field mask":  {"parent": "depots/north", "readMask": "colour"},
	} {
		_, err := d.Call(d.context(t), "ListCrates", request)
		if got := fieldsOf(err); status.Code(err) != codes.InvalidArgument || got != want {
			t.Errorf("got %v with %q, want %q", err, got, want)
		}
	}
	if _, err := d.Call(metadata.AppendToOutgoingContext(d.context(t), "x-goog-request-params", "parent=other"), "ListCrates", refclient.Object{"parent": "depots/north"}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("another parent in the header: %v", err)
	}
	if seen != 0 {
		t.Errorf("the handler has seen %d", seen)
	}
	body := grpcwire.Frame(nil, []byte("\x0a\x0cdepots/north\xa0\x06\x01")) // the field 100
	r := httptest.NewRequest(http.MethodPost, "/"+listCrates+"?pageSize=1", bytes.NewReader(body))
	r.Header = http.Header{"Content-Type": {"application/grpc"}, "Authorization": {"Bearer " + d.Creds().Bearer}}
	w := httptest.NewRecorder()
	if d.Handler().ServeHTTP(w, r); seen != 1 {
		t.Errorf("a field that is not declared: %v", w.Header())
	}
}

// Whatever is no scoped call has an answer that a gRPC client can read, and does not wait for the end of the request.
func TestCallsWithoutAHandler(t *testing.T) {
	d := newDepot(t, nil)
	ctx, stop := context.WithTimeout(d.context(t), 10*time.Second)
	defer stop()
	for path, tc := range map[string]struct {
		gap     string
		message string
	}{
		"/depot.v1.Depot/Load":  {"not-implemented; op=depot.v1.Depot/Load", "Not Implemented"},
		"/depot.v1.Depot/Other": {"", "unknown method"},
		"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo": {"", "unknown method"},
	} {
		stream, err := d.conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, path)
		if err != nil {
			t.Fatal(err)
		}
		err = stream.RecvMsg(&errdetails.ErrorInfo{}) // the client has not ended its side
		if status.Code(err) != codes.Unimplemented || status.Convert(err).Message() != tc.message {
			t.Errorf("%s: got %v", path, err)
		}
		if got := strings.Join(stream.Trailer().Get(contract.GapHeader), ""); got != tc.gap {
			t.Errorf("%s: the gap is %q", path, got)
		}
	}
	var header metadata.MD
	_, err := d.Call(d.context(t), "GetCrate", refclient.Object{"name": openCrate}, grpc.Trailer(&header)) // where a client has the headers of an answer without a message
	if got := header.Get(contract.GapHeader); status.Code(err) != codes.Unimplemented || len(got) != 1 || got[0] != "not-implemented; op="+getCrate {
		t.Errorf("without a handler: %v, %v", err, got)
	}
	if _, err := d.Call(t.Context(), "GetCrate", refclient.Object{"name": openCrate}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("without a credential: %v", err)
	}
}

func TestHeadersOfAMessage(t *testing.T) {
	config, err := refgrpc.Contract.ReadFile("harness.yaml") // the budget of another specification is not told
	if err != nil {
		t.Fatal(err)
	}
	d := newDepot(t, map[string]string{"harness.yaml": string(config) + "rateLimit: { status: 403, headers: { limit: X-Limit, remaining: X-Remaining, reset: X-Reset } }\n"})
	d.Handle(getCrate, func(*Request) (*Response, error) {
		resp := JSON(200, Object{"name": openCrate})
		for _, name := range []string{"x-other", "content-type", "grpc-status", "Trailer", contract.GapHeader, contract.FaultHeader, contract.ErrorHeader} {
			resp.Header[name] = []string{"7"}
		}
		return resp, nil
	})
	var header, trailer metadata.MD
	got, err := d.Call(d.context(t), "GetCrate", refclient.Object{"name": openCrate}, grpc.Header(&header), grpc.Trailer(&trailer))
	if err != nil || got["name"] != openCrate || strings.Join(header.Get("x-other"), "") != "7" {
		t.Errorf("got %v %v, %v", got, err, header)
	}
	r := httptest.NewRequest(http.MethodPost, "/"+getCrate, bytes.NewReader(grpcwire.Frame(nil, []byte("\x0a\x18"+openCrate))))
	r.Header = http.Header{"Content-Type": {"application/grpc"}, "Authorization": {"Bearer " + d.Creds().Bearer}}
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, r)
	want := http.Header{"Content-Type": {"application/grpc"}, "Trailer": {"Grpc-Status"}, "X-Other": {"7"}}
	if got := w.Result(); !reflect.DeepEqual(got.Header, want) || got.Trailer.Get("Grpc-Status") != "0" { //nolint:bodyclose // it is in memory
		t.Errorf("sent are %v and %v", got.Header, got.Trailer)
	}
}

// Over HTTP/1.1, which the proxy uses, the trailers are announced: Go drops them otherwise. An error has none.
func TestTrailersOverHTTP1(t *testing.T) {
	d := newDepot(t, nil)
	d.Handle(watchCrates, func(*Request) (*Response, error) { return Stream(), nil })
	server := httptest.NewServer(d.Handler())
	defer server.Close()
	for path, code := range map[string]string{"/" + watchCrates: "0", "/" + getCrate: "12", "/other.v1.Other/Get": "16"} {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+path, bytes.NewReader(grpcwire.Frame(nil, []byte("\x0a\x0cdepots/north"))))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/grpc")
		if code != "16" {
			r.Header.Set("Authorization", "Bearer "+d.Creds().Bearer)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
		place := resp.Header
		if code == "0" {
			place = resp.Trailer
		}
		if place.Get("Grpc-Status") != code || resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/grpc" {
			t.Errorf("%s: %d %v, trailers %v", path, resp.StatusCode, resp.Header, resp.Trailer)
		}
	}
}

func TestMask(t *testing.T) {
	object := Object{"name": "a", "size": Object{"width": 1, "height": 2}, "labels": Object{"k": "v"}, "parts": []any{Object{"id": 1, "of": "x", "n": 3}, "text"}}
	for mask, want := range map[string]Object{
		"":                       object,
		"*":                      object,
		"name":                   {"name": "a"},
		"size.width":             {"size": Object{"width": 1}},
		"size.width,size.height": {"size": Object{"width": 1, "height": 2}},
		"size,size.width":        {"size": Object{"width": 1, "height": 2}},
		"name.x,none,none.x":     {},
		"labels.k":               {"labels": Object{"k": "v"}},
		"parts.id,parts.of":      {"parts": []any{Object{"id": 1, "of": "x"}, "text"}},
	} {
		if got := Mask(&Request{Body: map[string]any{"readMask": mask}}, object); !reflect.DeepEqual(got, want) {
			t.Errorf("%q gives %v", mask, got)
		}
	}
	if len(object["size"].(Object)) != 2 || len(object["parts"].([]any)[0].(Object)) != 3 {
		t.Error("the object itself has changed")
	}
}

// raws is a codec whose view is not the message.
type raws struct{ messenger }

func (raws) View(_ string, req *codec.Request, _ *codec.Response) (*codec.Request, *codec.Response) {
	seen := *req
	seen.Body = []byte(`{"data": "a text"}`)
	return &seen, nil
}

func (raws) Unseal(string, *codec.Request) []byte { return []byte(`{"data": "YQ=="}`) }

// A handler works with the message, and not with what is shown of it.
func TestAHandlerReadsTheMessage(t *testing.T) {
	c := &call{Request: &Request{}, raw: &codec.Request{}, messages: raws{}, match: codec.Match{Status: codec.Scoped}}
	if got := string(c.open()); got != `{"data": "YQ=="}` {
		t.Errorf("got %s", got)
	}
}
