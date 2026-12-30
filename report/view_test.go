package report

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/protobuf"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
)

const listCrates = "depot.v1.Depot/ListCrates"

// calls makes exchanges over gRPC, as the proxy has them.
type calls struct {
	t      testing.TB
	folder *contract.Folder
	codec  *protobuf.Codec
	spec   *protospec.Spec
}

func newCalls(t testing.TB) *calls {
	t.Helper()
	folder, err := contract.Open(refgrpc.Contract)
	if err != nil {
		t.Fatal(err)
	}
	c := &calls{t: t, folder: folder}
	if c.codec, err = protobuf.New(folder, "depot"); err != nil {
		t.Fatal(err)
	}
	if c.spec, err = protospec.Open(folder.Specs["depot"].SubsetData); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *calls) writer(t *testing.T, level Level) (*Writer, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "out")
	w, err := New(dir, Options{Scope: c.folder.Scope, Config: c.folder.Config, FailOn: "bar", Level: level})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return w, dir
}

func (c *calls) request(text string) []byte {
	c.t.Helper()
	m := dynamicpb.NewMessage(c.spec.Method(listCrates).Input())
	if err := protojson.Unmarshal([]byte(text), m); err != nil {
		c.t.Fatal(err)
	}
	data, err := proto.Marshal(m)
	if err != nil {
		c.t.Fatal(err)
	}
	return data
}

func (c *calls) answer(status int, message any, more map[string]any) *codec.Response {
	c.t.Helper()
	var messages []any
	if message != nil {
		messages = []any{message}
	}
	resp, err := c.codec.Seal(listCrates, &codec.Request{Header: http.Header{"Content-Type": {"application/grpc"}}}, status, messages, more)
	if err != nil {
		c.t.Fatal(err)
	}
	return resp
}

// call is a good one. change makes it another one.
func (c *calls) call(change func(*Exchange)) Exchange {
	c.t.Helper()
	e := Exchange{Time: start, Mode: "endpoint", Spec: "depot", Host: "depot.example.com", Verdict: contract.OK, Names: c.codec, Viewer: c.codec,
		Request: &codec.Request{Method: "POST", Path: "/" + listCrates, Header: http.Header{"Content-Type": {"application/grpc"}, "Te": {"trailers"}, "Authorization": {"Bearer " + token}},
			Body: grpcwire.Frame(nil, c.request(`{"parent": "depots/north", "pageSize": 2}`))},
		Response: c.answer(200, map[string]any{"crates": []any{map[string]any{"name": "depots/north/crates/a", "weight": "7"}}}, nil),
	}
	e.Match = c.codec.Identify(e.Request)
	if change != nil {
		change(&e)
	}
	return e
}

func TestTheRecordOfACall(t *testing.T) {
	c := newCalls(t)
	w, dir := c.writer(t, Debug)
	add(t, w, c.call(nil), c.call(func(e *Exchange) {
		e.Response = c.answer(404, nil, map[string]any{"message": "no 100% ä", "details": []any{map[string]any{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "GONE"}}})
	}))
	all, err := Records(dir)
	if err != nil || len(all) != 2 {
		t.Fatalf("%d records, %v", len(all), err)
	}
	good, wrong := all[0], all[1]
	if good.Response.Status != 200 || !slices.Contains(good.Response.Headers, "grpc-status") || !slices.Equal(good.Request.Fields, []string{"/pageSize", "/parent"}) || !slices.Contains(good.Response.Fields, "/crates/weight") {
		t.Errorf("got %+v and %+v", good.Request, good.Response)
	}
	if sent, _ := json.Marshal(good.Request.Values.Body); string(sent) != `{"pageSize":2,"parent":"depots/north"}` || !slices.Equal(good.Request.Values.Headers["content-type"], []string{"application/grpc"}) {
		t.Errorf("debug has %+v", good.Request.Values)
	}
	body, _ := json.Marshal(wrong.Response.Values.Body)
	if wrong.Response.Status != 404 || string(body) != `{"error":{"code":404,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"GONE"}],"message":"no 100% ä","status":"NOT_FOUND"}}` {
		t.Errorf("got %d %s", wrong.Response.Status, body)
	}
	if h := wrong.Response.Values.Headers; !slices.Equal(h["grpc-message"], []string{"no 100% ä"}) || !slices.Equal(h["grpc-status-details-bin"], []string{"[binary]"}) {
		t.Errorf("got %v", h)
	}
	coverage, err := read(dir, contract.CoverageFile, contract.ParseCoverageReport)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range coverage.Operations {
		if o.Op == listCrates && (o.OK != 1 || o.Other != 1 || !slices.Equal(o.Statuses, []int{200, 404})) {
			t.Errorf("coverage has %+v", o)
		}
	}
}

func pressed(data []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	_, _ = w.Write(data)
	_ = w.Close()
	body := grpcwire.Frame(nil, out.Bytes())
	body[0] = 1
	return body
}

// TestValuesOfACall is TestValuesAreWrittenAtDebugOnly for the places that a call over gRPC has.
func TestValuesOfACall(t *testing.T) {
	c := newCalls(t)
	quoted := func(format, v string) []byte { return c.request(strings.ReplaceAll(format, "VALUE", v)) }
	crate := func(crate map[string]any) func(e *Exchange) {
		return func(e *Exchange) { e.Response = c.answer(200, map[string]any{"crates": []any{crate}}, nil) }
	}
	for name, tc := range map[string]struct {
		shown bool
		put   func(e *Exchange, v string)
	}{
		"a field of the request": {true, func(e *Exchange, v string) { e.Request.Body = grpcwire.Frame(nil, quoted(`{"parent": "VALUE"}`, v)) }},
		"the token of a page":    {true, func(e *Exchange, v string) { e.Request.Body = grpcwire.Frame(nil, quoted(`{"pageToken": "VALUE"}`, v)) }},
		"a compressed request": {true, func(e *Exchange, v string) {
			e.Request.Header.Set("Grpc-Encoding", "gzip")
			e.Request.Body = pressed(quoted(`{"parent": "VALUE"}`, v))
		}},
		"metadata":              {true, func(e *Exchange, v string) { e.Request.Header.Set("X-Anything", v) }},
		"parameters of routing": {true, func(e *Exchange, v string) { e.Request.Header.Set("X-Goog-Request-Params", "parent="+v) }},
		"a field":               {true, func(e *Exchange, v string) { crate(map[string]any{"name": v})(e) }},
		"the value of a map":    {true, func(e *Exchange, v string) { crate(map[string]any{"labels": map[string]any{"a": v}})(e) }},
		"the key of a map":      {true, func(e *Exchange, v string) { crate(map[string]any{"labels": map[string]any{v: "a"}})(e) }},
		"a message of an error": {true, func(e *Exchange, v string) { e.Response = c.answer(400, nil, map[string]any{"message": "no " + v}) }},
		"a detail": {true, func(e *Exchange, v string) {
			e.Response = c.answer(400, nil, map[string]any{"details": []any{map[string]any{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "metadata": map[string]any{"x": v}}}})
		}},
		"a parameter of the query": {true, func(e *Exchange, v string) { e.Request.RawQuery = "filter=" + v }},
		"the key in the query":     {false, func(e *Exchange, v string) { e.Request.RawQuery = "alt=json&key=" + v }},
		"another trailer":          {true, func(e *Exchange, v string) { e.Response.Trailer.Set("X-Trailer", v) }},
		"binary metadata":          {false, func(e *Exchange, v string) { e.Request.Header.Set("X-Some-Bin", v) }},
		"a binary trailer":         {false, func(e *Exchange, v string) { e.Response.Trailer.Set("X-Some-Bin", v) }},
		"Authorization":            {false, func(e *Exchange, v string) { e.Request.Header.Set("Authorization", "Bearer "+v) }},
		"an API key":               {false, func(e *Exchange, v string) { e.Request.Header.Set("X-Goog-Api-Key", v) }},
		"the token of IAM":         {false, func(e *Exchange, v string) { e.Request.Header.Set("X-Goog-Iam-Authorization-Token", v) }},
		"that of a proxy":          {false, func(e *Exchange, v string) { e.Request.Header.Set("X-Goog-Iap-Jwt-Assertion", v) }},
		"a field that nobody declares": {false, func(e *Exchange, v string) {
			e.Request.Body = grpcwire.Frame(nil, append([]byte{0xea, 0x04, byte(len(v))}, v...))
		}},
		"a request that cannot be read": {false, func(e *Exchange, v string) { e.Request.Body = []byte("no frame " + v) }},
		"an answer that cannot be read": {false, func(e *Exchange, v string) { e.Response.Body = []byte("no frame " + v) }},
		"a call that nobody knows": {false, func(e *Exchange, v string) {
			e.Verdict, e.Match, e.Names, e.Viewer, e.Response = contract.UnknownOperation, codec.Match{}, nil, nil, nil
			e.Request.Path, e.Request.Body = "/other.Service/Get", grpcwire.Frame(nil, []byte(v))
		}},
		"one that is not in the scope": {false, func(e *Exchange, v string) {
			e.Verdict, e.Match = contract.UnscopedOperation, codec.Match{Op: "depot.v1.Depot/Load", Path: "/depot.v1.Depot/Load", Status: codec.Unscoped}
			e.Request.Body = grpcwire.Frame(nil, []byte(v))
		}},
	} {
		for level := range levelNames {
			w, dir := c.writer(t, level)
			value := "zq" + rand.Text()
			add(t, w, c.call(func(e *Exchange) { tc.put(e, value) }))
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			found := false
			for file, text := range filesOf(t, dir) {
				if strings.Contains(text, value) || strings.Contains(text, base64.StdEncoding.EncodeToString([]byte(value))[:20]) {
					if found = true; level != Debug || !tc.shown {
						t.Errorf("%s, %s: %s has it: %s", level, name, file, text)
					}
				}
			}
			if level == Debug && found != tc.shown {
				t.Errorf("%s: debug shows it: %v", name, found)
			}
			gate, err := NewGate("none", "none")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := gate.Judge(dir); err != nil {
				t.Errorf("%s, %s: the reports do not agree: %v", level, name, err)
			}
		}
	}
}

// legible is a codec that shows another query and body than the ones that were sent.
type legible struct{}

func (legible) View(_ string, req *codec.Request, resp *codec.Response) (*codec.Request, *codec.Response) {
	seen, back := *req, *resp
	seen.RawQuery, seen.Body = "key="+vendorToken(), []byte(`{"key": "`+vendorToken()+`"}`)
	return &seen, &back
}

func vendorToken() string { return "gh" + "p_" + strings.Repeat("aB3", 12) }

// A credential in base64 is none that anybody would find, so the query is that of the view too.
func TestTheQueryOfTheView(t *testing.T) {
	c := newCalls(t)
	w, dir := c.writer(t, Debug)
	add(t, w, c.call(func(e *Exchange) { e.Viewer, e.Request.RawQuery = legible{}, "key=Z2hwX2" }))
	all, err := Records(dir)
	if err != nil || len(all) != 1 || !slices.Equal(all[0].Request.Values.Query["key"], []string{"[redacted]"}) {
		t.Errorf("got %+v, %v", all[0].Request.Values, err)
	}
}

// A credential is in no file at debug either, whatever gRPC puts around it.
func TestNoCredentialOfACall(t *testing.T) {
	c := newCalls(t)
	for kind, secret := range secrets(t) {
		if strings.Contains(secret, "\n") {
			continue // no field of one line has the key of the App
		}
		w, dir := c.writer(t, Debug)
		text, _ := json.Marshal(map[string]string{"parent": secret})
		add(t, w,
			c.call(func(e *Exchange) {
				e.Request.Header.Set("Grpc-Encoding", "gzip")
				e.Request.Body = pressed(c.request(string(text)))
			}),
			c.call(func(e *Exchange) { e.Request.Header.Set("X-Goog-Request-Params", "parent="+escapeAll(secret)) }),
			c.call(func(e *Exchange) { e.Response = c.answer(400, nil, map[string]any{"message": "ä " + secret}) }),
			c.call(func(e *Exchange) { e.Response.Trailer.Set("Grpc-Message", escapeAll(secret)) }),
			c.call(func(e *Exchange) {
				e.Response = c.answer(200, map[string]any{"crates": []any{map[string]any{"labels": map[string]any{secret: secret}}}}, nil)
			}),
		)
		checkNoSecret(t, kind, dir, secret)
	}
}

// A field without presence that always had its default value is named: it can as well be one that the emulator forgot. One
// answer with another value is enough.
func TestFieldsWithTheirDefaultValue(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	o := options()
	o.Reads = map[string][]string{"orgs/get": {"/sealed", "/labels/x", "/gone", "/weight"}, "teams/list": {"/other"}}
	w, err := New(dir, o)
	if err != nil {
		t.Fatal(err)
	}
	said := func(unset, set []string, lacks ...string) func(*Exchange) {
		return func(e *Exchange) { e.Has, e.Lacks, e.Unset, e.Set = []string{"/name"}, lacks, unset, set }
	}
	add(t, w, exchange("orgs/get", contract.OK, said([]string{"/labels", "/sealed", "/size/width", "/weight"}, nil, "/gone")))
	add(t, w, exchange("orgs/get", contract.OK, said([]string{"/sealed"}, []string{"/weight"})))
	add(t, w, exchange("orgs/get", contract.OK, func(e *Exchange) { e.Response.Status, e.Set = 404, []string{"/sealed"} }))
	add(t, w, exchange("teams/list", contract.OK, said(nil, []string{"/other"})))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	gate, err := NewGate("bar", "none")
	if err != nil {
		t.Fatal(err)
	}
	result, err := gate.Judge(dir)
	if err != nil || len(result.Reasons)+len(result.NotJudged) > 0 {
		t.Fatalf("a note is no violation: %+v, %v", result, err)
	}
	want := []string{
		"orgs/get: the plan reads /gone, and no answer had it", "a vendor can leave such a field out",
		"orgs/get: the plan reads what was false, 0 or empty in every answer: /sealed, /labels/x", "orgs/get: false, 0 or empty in every answer: /labels, /size/width",
		"protobuf does not send such a value",
	}
	if !slices.EqualFunc(result.Notes, want, strings.HasPrefix) {
		t.Errorf("got %q", result.Notes)
	}
	coverage, err := read(dir, contract.CoverageFile, contract.ParseCoverageReport)
	if err != nil || !slices.Equal(coverage.Operations[0].Defaults, []string{"/labels", "/sealed", "/size/width"}) || !slices.Equal(coverage.Operations[0].Read, []string{"/sealed", "/labels/x", "/gone"}) || coverage.Operations[2].Defaults != nil {
		t.Errorf("the file has %+v, %v", coverage, err)
	}
}

// A field that the client has to send, and that has the default value of a number, a truth or an enum, is named once: the
// client can have sent it or have forgotten it. That is no violation.
func TestRequiredFieldsWithTheirDefaultValue(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	w, err := New(dir, options())
	if err != nil {
		t.Fatal(err)
	}
	asked := func(unsure ...string) func(*Exchange) { return func(e *Exchange) { e.Unsure = unsure } }
	add(t, w, exchange("orgs/get", contract.OK, asked("/view")), exchange("orgs/get", contract.OK, asked("/count", "/view")), exchange("orgs/get", contract.OK, asked()), exchange("teams/list", contract.OK, asked()))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	gate, err := NewGate("bar", "none")
	if err != nil {
		t.Fatal(err)
	}
	result, err := gate.Judge(dir)
	if err != nil || len(result.Reasons)+len(result.NotJudged) > 0 {
		t.Fatalf("a note is no violation: %+v, %v", result, err)
	}
	want := []string{"orgs/get: required, and sent as 0 or false, or not at all: /count, /view", "protobuf sends neither, so nothing tells whether the client forgot them"}
	if !slices.Equal(result.Notes, want) {
		t.Errorf("got %q", result.Notes)
	}
	coverage, err := read(dir, contract.CoverageFile, contract.ParseCoverageReport)
	if err != nil || !slices.Equal(coverage.Operations[0].Unsure, []string{"/count", "/view"}) || coverage.Operations[2].Unsure != nil {
		t.Errorf("the file has %+v, %v", coverage, err)
	}
}
