package conformance

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/protobuf"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// The cases of a protobuf specification are those of any other. What differs is here: a client of gRPC has no transport that
// the suite could look into, so the proxy tells of its calls; an answer is read through its view, over gRPC and over REST;
// and a stream is a list of messages.

// Context ties the calls that are made with it to the case that the client was made for. The driver gives every binding such
// a context, so it is needed only for a call that a client makes elsewhere, such as in NewClient.
func (e Endpoint) Context(ctx context.Context) context.Context {
	if e.caseID == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, strings.ToLower(contract.CaseHeader), inHeader(e.caseID))
}

// watch hears from the proxy of the calls over gRPC, and gives each to its case.
type watch struct {
	mu    sync.Mutex
	now   *transport // of the case that runs
	cases map[string]*transport
	named map[string]*transport // by the id as a header has it
}

func (w *watch) begin(t *transport) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cases == nil {
		w.cases, w.named = map[string]*transport{}, map[string]*transport{}
	}
	w.now, w.cases[t.id], w.named[inHeader(t.id)] = t, t, t
}

// Asked implements proxy.Watcher. A client that does not pass its context on loses the name of the case. The call belongs to
// the one that runs then, because they run one after the other.
func (w *watch) Asked(r *http.Request) {
	w.mu.Lock()
	if !grpcwire.IsCall(r.Header.Get("Content-Type")) {
		if w.now != nil { // one that goes past the transport of its endpoint is there too
			w.now.arrived.Store(true)
		}
		w.mu.Unlock()
		return
	}
	t := w.named[r.Header.Get(contract.CaseHeader)]
	if t == nil && w.now != nil {
		t = w.now
		t.lost.Store(true)
	}
	w.mu.Unlock()
	if t != nil {
		t.arrived.Store(true)
		r.Header.Set(contract.CaseHeader, t.id) // as the reports have it
	}
	if t != nil && t.bad {
		t.spoil(r, badToken)
	}
}

// Answered implements proxy.Watcher.
func (w *watch) Answered(e report.Exchange, refused int) {
	w.mu.Lock()
	t, now := w.cases[e.Case], w.now
	w.mu.Unlock()
	address, err := url.Parse(e.Request.Base + e.Request.Path)
	if err != nil {
		address = &url.URL{}
	}
	switch isCall := grpcwire.IsCall(e.Request.Header.Get("Content-Type")); {
	case t == nil && !isCall && now != nil:
		now.past.Store(true) // the transport would have named the case
		return
	case t == nil:
		return
	case !isCall:
		one := heard{op: e.Match.Op, method: e.Request.Method, path: address.EscapedPath(), query: e.Request.RawQuery, body: e.Request.Body, status: refused, seq: *e.Seq}
		if refused == 0 && e.Response != nil {
			one.status = e.Response.Status
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		t.heard = append(t.heard, one)
		return
	}
	out := exchange{status: refused, op: e.Match.Op, seq: *e.Seq, sent: &http.Request{Method: e.Request.Method, URL: address}}
	if c, ok := e.Viewer.(*protobuf.Codec); ok && e.Response != nil {
		out.message(c, e.Match.Op, e.Request, e.Response)
	}
	out.overGRPC = true
	t.mu.Lock()
	defer t.mu.Unlock()
	t.calls = append(t.calls, out)
}

// message gives an exchange the form that the cases read: the status as HTTP has it, and the body as JSON. The view is for who
// reads a report: it shows bytes as text, or how many they are, so it is no measure of a good answer.
func (e *exchange) message(c *protobuf.Codec, op string, asked *codec.Request, answer *codec.Response) {
	sent, seen := c.View(op, asked, answer)
	e.asks, e.request, e.status, e.header, e.body, e.data = sent.Body, asked, seen.Status, answer.Header, seen.Body, c.Received(op, answer, false)
	if whole := c.Received(op, answer, true); whole != nil {
		e.body, _ = json.Marshal(whole) // it was read from JSON
	}
}

// rpc makes a call of a protobuf specification without a client library, over gRPC.
func (d *driver[C]) rpc(ctx context.Context, t *transport, auth Auth, op contract.ScopeOperation, params map[string]any) (Output, error) {
	c := d.protos[op.Spec]
	built, err := c.Build(op.ID, params)
	if err != nil {
		return Output{}, ownError(err.Error())
	}
	resp, err := d.deliver(ctx, t, auth, op, built)
	if err != nil {
		return Output{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return Output{}, err
	}
	e := exchange{}
	if e.message(c, op.ID, built, &codec.Response{Status: resp.StatusCode, Header: resp.Header, Trailer: resp.Trailer, Body: body}); e.failed() {
		return Output{}, statusError(e.status)
	}
	paging := c.Paging(op.ID)
	if paging.Next == "" {
		return Output{}, nil
	}
	v, err := decoded(e.body)
	if err != nil {
		return Output{}, errNoJSON
	}
	return Output{Next: valueFor(paging.Cursor, at(v, paging.Next))}, nil
}

// wrongCode says why the error of a client of gRPC does not tell a plugin what the vendor answered.
func wrongCode(o *outcome, call exchange, want int) string {
	if !call.overGRPC || o.raw {
		return ""
	}
	s, ok := status.FromError(o.err)
	if !ok {
		return fmt.Sprintf("the client's error has no code of gRPC, so a plugin cannot tell that it stands for the status %d", want)
	}
	if code := grpcwire.Code(s.Code()); code.HTTP() != want { //nolint:gosec // a code is a small number
		return fmt.Sprintf("the client's error has the code %s, which does not stand for the status %d", code, want)
	}
	return ""
}

// received is the part of an answer that a client's value is about. Most libraries give the items of a list and not the
// message around them.
func received(c *protobuf.Codec, op string, typed, answer any) any {
	_, isList := typed.([]any)
	if _, isMessage := answer.(map[string]any); isList && isMessage {
		if items := c.Items(op); items != "" {
			return at(answer, items)
		}
	}
	return answer
}

// protoPlace says where an answer has what an expect names, when only one place fits.
func (d *driver[C]) protoPlace(c *protobuf.Codec, op string, expect *contract.CaseExpect) string {
	r := d.resource(expect.Resource)
	if expect.At != "" || r == nil {
		return expect.At
	}
	if places := c.PlacesOf(op, r.Schema, expect.Key == ""); len(places) == 1 {
		return places[0]
	}
	return "" // the answer itself, or its only list
}

// instead lists where a message of a stream has something when it is of another kind than what an expect is about.
func (d *driver[C]) instead(op contract.ScopeOperation, expect *contract.CaseExpect) []string {
	if c := d.protos[op.Spec]; c != nil && expect != nil {
		return c.Instead(op.ID, expect.At)
	}
	return nil
}

// isInvalid tells whether a finding is about the parameter that a case of the kind invalid has a wrong value for.
func isInvalid(r *contract.Record, f contract.Finding) bool {
	name, is := strings.CutPrefix(r.Case, r.Op+"/invalid/")
	if !is {
		return false
	}
	return f.Kind == contract.ReqBodyInvalid && (f.At == "/"+name || strings.HasPrefix(f.At, "/"+name+"/"))
}

// inHeader writes the id of a case as every client of gRPC takes it for metadata, which is ASCII. The name of a file is a
// part of it. No two ids look the same.
func inHeader(id string) string {
	var out strings.Builder
	for i := range len(id) {
		if c := id[i]; c <= ' ' || c > '~' || c == '%' {
			fmt.Fprintf(&out, "%%%02X", c)
		} else {
			out.WriteByte(c)
		}
	}
	return out.String()
}
