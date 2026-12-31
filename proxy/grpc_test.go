package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	_ "google.golang.org/grpc/encoding/gzip" // clients offer it then
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/protobuf"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
	"github.com/compliance-framework/ccf-plugin-harness/internal/hostmap"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

const (
	service     = "depot.v1.Depot/"
	listCrates  = service + "ListCrates"
	getCrate    = service + "GetCrate"
	watchCrates = service + "WatchCrates"
	depotHost   = "depot.example.com"
)

// depot is a proxy on the reference contract for gRPC before a stub that speaks HTTP/1.1 with trailers.
type depot struct {
	*setup
	spec  *protospec.Spec
	codec *protobuf.Codec
}

func startDepot(t *testing.T, change ...func(*Options)) *depot {
	t.Helper()
	folder, err := contract.Open(refgrpc.Contract)
	if err != nil {
		t.Fatal(err)
	}
	folder.SignIn.JWT = nil // the stub has no client with a key
	d := &depot{setup: &setup{folder: folder, stub: newStub(t, folder), dir: filepath.Join(t.TempDir(), "out")}}
	if d.spec, err = protospec.Open(folder.Specs["depot"].SubsetData); err != nil {
		t.Fatal(err)
	}
	if d.codec, err = protobuf.New(folder, "depot"); err != nil {
		t.Fatal(err)
	}
	w, err := report.New(d.dir, report.Options{Scope: folder.Scope, Config: folder.Config, SignIn: folder.SignIn, FailOn: "bar"})
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Folder: folder, Report: w, Upstream: d.stub.URL, Listen: "127.0.0.1:0", Forward: "127.0.0.1:0"}
	for _, c := range change {
		c(&o)
	}
	if d.Proxy, err = Start(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = d.Close(ctx)
		_ = w.Close()
	})
	d.stub.does(d.pages)
	return d
}

// request is what came to the stub, which has read the body already.
func (d *depot) request(r *http.Request) *codec.Request {
	return &codec.Request{Method: r.Method, Path: r.URL.EscapedPath(), Header: r.Header, Body: []byte(d.stub.bodies[len(d.stub.bodies)-1])}
}

// give writes an answer as the kit does: trailers are named first, and an error has its status in the header.
func give(w http.ResponseWriter, resp *codec.Response) {
	for name, v := range resp.Header {
		w.Header()[name] = v
	}
	if len(resp.Body) == 0 {
		for name, v := range resp.Trailer {
			w.Header()[name] = v
		}
		w.WriteHeader(resp.Status)
		return
	}
	for name := range resp.Trailer {
		w.Header().Add("Trailer", name)
	}
	w.WriteHeader(resp.Status)
	_, _ = w.Write(resp.Body)
	for name, v := range resp.Trailer {
		w.Header()[name] = v
	}
}

// says answers with objects, or with an error.
func (d *depot) says(status int, messages []any, more map[string]any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resp, err := d.codec.Seal(strings.TrimPrefix(r.URL.Path, "/"), d.request(r), status, messages, more)
		if err != nil {
			panic(err)
		}
		give(w, resp)
	}
}

func crate(id string) map[string]any { return map[string]any{"name": "depots/north/crates/" + id} }

// pages has two pages of crates, and a stream of three events.
func (d *depot) pages(w http.ResponseWriter, r *http.Request) {
	op := strings.TrimPrefix(r.URL.Path, "/")
	messages := []any{map[string]any{"crates": []any{crate("a"), crate("b")}, "nextPageToken": "p2"}}
	req := d.request(r)
	view, _ := d.codec.View(op, req, nil)
	switch {
	case op == watchCrates:
		event := map[string]any{"crate": crate("a")}
		messages = []any{event, event, event}
	case op == getCrate:
		messages = []any{crate("a")}
	case strings.Contains(string(view.Body), `"pageToken":"p2"`):
		messages = []any{map[string]any{"crates": []any{crate("c")}}}
	}
	resp, err := d.codec.Seal(op, req, 200, messages, nil)
	if err != nil {
		panic(err)
	}
	give(w, resp)
}

// message is one of a method, with what a JSON text says.
func (d *depot) message(t *testing.T, op string, answer bool, text string) *dynamicpb.Message {
	t.Helper()
	m := d.spec.Method(op).Input()
	if answer {
		m = d.spec.Method(op).Output()
	}
	out := dynamicpb.NewMessage(m)
	if err := protojson.Unmarshal([]byte(text), out); err != nil {
		t.Fatal(err)
	}
	return out
}

var ways = []string{"TLS", "no TLS", "forward"}

// dial is a client of the real library.
func (d *depot) dial(t *testing.T, way string) *grpc.ClientConn {
	t.Helper()
	target, options := d.Address(), []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool(d.setup)}))}
	switch way {
	case "no TLS":
		options = []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}
	case "forward":
		target = "passthrough:///" + depotHost + ":443"
		options = append(options, grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return tunnelTo(t, d.setup, depotHost), nil }))
	}
	conn, err := grpc.NewClient(target, options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func inMode(way string) func(*Options) {
	return func(o *Options) {
		if way == "forward" {
			o.Mode = ModeForward
		}
	}
}

func signedIn(ctx context.Context) context.Context { return withToken(ctx, token) }

func withToken(ctx context.Context, token string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
}

// ends closes the run, and wants it to be judged and clean.
func (d *depot) ends(t *testing.T) *report.Result {
	t.Helper()
	if err := d.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	return d.judge(t, "bar")
}

func (d *depot) endsClean(t *testing.T) {
	t.Helper()
	if got := d.ends(t); len(got.NotJudged)+len(got.Reasons) != 0 {
		t.Errorf("a clean run: %+v", got)
	}
}

// doubtful is a codec that cannot tell whether a client sent a field. The depot has none of that kind.
type doubtful struct{ *protobuf.Codec }

func (doubtful) Unsure(string, *codec.Request) []string { return []string{"/planted"} }

func TestAClientOfGRPCReadsTwoPages(t *testing.T) {
	for _, way := range ways {
		d := startDepot(t, inMode(way))
		for i := range d.routes {
			if d.routes[i].Spec == "depot" {
				d.routes[i].Codec = doubtful{d.codec}
			}
		}
		conn := d.dial(t, way)
		ctx, cancel := context.WithTimeout(signedIn(t.Context()), time.Minute)
		defer cancel()
		var names []string
		for next, first := "", true; first || next != ""; first = false {
			out := d.message(t, listCrates, true, `{}`)
			if err := conn.Invoke(ctx, "/"+listCrates, d.message(t, listCrates, false, fmt.Sprintf(`{"parent": "depots/north", "pageSize": 2, "pageToken": %q}`, next)), out); err != nil {
				t.Fatalf("%s: %v", way, err)
			}
			var page struct {
				Crates        []struct{ Name string }
				NextPageToken string
			}
			data, _ := protojson.Marshal(out)
			if err := json.Unmarshal(data, &page); err != nil {
				t.Fatal(err)
			}
			for _, c := range page.Crates {
				names = append(names, strings.TrimPrefix(c.Name, "depots/north/crates/"))
			}
			next = page.NextPageToken
		}
		if !slices.Equal(names, []string{"a", "b", "c"}) {
			t.Errorf("%s: got %q", way, names)
		}
		r := d.stub.last(t)
		if h := r.Header; r.ProtoMajor != 1 || h.Get("Te") != "trailers" || h.Get("Grpc-Timeout") == "" || h.Values("Grpc-Accept-Encoding") != nil || h.Get("Content-Type") != "application/grpc" {
			t.Errorf("%s: the emulator got %v", way, h)
		}
		if want := map[string]string{"TLS": "https", "no TLS": "http", "forward": "https"}[way]; r.Header.Get("X-Forwarded-Proto") != want {
			t.Errorf("%s: the emulator got %v", way, r.Header)
		}
		_ = conn.Close()
		d.endsClean(t)
		if got := d.judge(t, "bar").Notes; !slices.ContainsFunc(got, func(note string) bool {
			return strings.HasPrefix(note, listCrates+": false, 0 or empty in every answer: ") && strings.Contains(note, "/crates/sealed") && !strings.Contains(note, "/crates/name")
		}) {
			t.Errorf("%s: the notes are %q", way, got)
		} else if !slices.ContainsFunc(got, func(note string) bool {
			return strings.HasPrefix(note, listCrates+": required, and sent as 0") && strings.HasSuffix(note, ": /planted")
		}) {
			t.Errorf("%s: what the codec is not sure of is in no note: %q", way, got)
		}
		if all := d.records(t); len(all) != 2 || all[1].Op != listCrates || all[1].Verdict != contract.OK || all[1].Request.Host != depotHost || all[1].Spec != "depot" {
			t.Errorf("%s: %d records, the last one %+v", way, len(all), all[len(all)-1])
		}
	}
}

func TestAStreamOfAnswers(t *testing.T) {
	d := startDepot(t)
	stream, err := d.dial(t, "TLS").NewStream(signedIn(t.Context()), &grpc.StreamDesc{ServerStreams: true}, "/"+watchCrates)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(stream.SendMsg(d.message(t, watchCrates, false, `{"parent": "depots/north"}`)), stream.CloseSend()); err != nil {
		t.Fatal(err)
	}
	for n := 0; ; n++ {
		err := stream.RecvMsg(d.message(t, watchCrates, true, `{}`))
		if err == nil {
			continue
		}
		if !errors.Is(err, io.EOF) || n != 3 {
			t.Errorf("%d messages, and then %v", n, err)
		}
		break
	}
	d.endsClean(t)
}

// A call whose client does not end its side, or says nothing at all, has its answer within a second.
func TestCallsThatAreAnsweredEarly(t *testing.T) {
	const reflection = "grpc.reflection.v1.ServerReflection/ServerReflectionInfo"
	for name, tc := range map[string]struct {
		op, token string
		silent    bool
		want      codes.Code
		verdict   contract.Verdict
		reasons   []string
	}{
		"reflection":                {reflection, token, false, codes.Unimplemented, contract.UnknownOperation, []string{"unknown-operation: POST "}},
		"no first message":          {reflection, token, true, codes.Unimplemented, contract.UnknownOperation, []string{"unknown-operation: "}},
		"a method of the service":   {service + "Burn", token, false, codes.Unimplemented, contract.UnknownOperation, []string{"unknown-operation: POST " + depotHost + "/" + service + "Burn"}},
		"a stream from the client":  {service + "Load", token, false, codes.Unimplemented, contract.UnscopedOperation, []string{"unscoped-operation: " + service + "Load"}},
		"a credential of elsewhere": {reflection, "Token-From-Elsewhere-0123456789", false, codes.Unauthenticated, contract.UnknownOperation, []string{"unknown-operation: ", "request-violation: a call that no operation has: req.foreign-credential"}},
	} {
		for _, way := range ways {
			t.Run(name+", "+way, func(t *testing.T) {
				t.Parallel()
				d := startDepot(t, inMode(way))
				ctx, cancel := context.WithTimeout(withToken(t.Context(), tc.token), long)
				defer cancel()
				conn := d.dial(t, way)
				stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, "/"+tc.op, grpc.WaitForReady(true))
				if err != nil {
					t.Fatal(err)
				}
				if !tc.silent {
					if err := stream.SendMsg(d.message(t, getCrate, false, `{"name": "depots/north/crates/a"}`)); err != nil {
						t.Fatal(err)
					}
				}
				err = stream.RecvMsg(d.message(t, getCrate, true, `{}`))
				if status.Code(err) != tc.want || !strings.Contains(status.Convert(err).Message(), "harness: ") { // a call that waits for more ends with its time
					t.Error(err)
				}
				if r := d.lastRecord(t); r.Verdict != tc.verdict || d.stub.count() != 0 {
					t.Errorf("the record is %+v, and %d requests reached the emulator", r, d.stub.count())
				}
				_ = conn.Close()
				if got := d.ends(t); len(got.NotJudged) != 0 || !slices.EqualFunc(got.Reasons, tc.reasons, strings.HasPrefix) {
					t.Errorf("got %q, %q", got.Reasons, got.NotJudged)
				}
			})
		}
	}
}

// Nobody else describes a call over gRPC, so one that comes to the path of a REST operation is none of it.
func TestACallAtAnAddressOfREST(t *testing.T) {
	s := start(t)
	c, base := speaker(t, s, "https", 2)
	body, writer := io.Pipe() // which never ends
	defer func() { _ = writer.Close() }()
	go func() { _, _ = writer.Write(grpcwire.Frame(nil, []byte("hello"))) }()
	req, err := http.NewRequest(http.MethodGet, base+"/orgs/a/members", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc+proto")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Grpc-Status") != "12" || resp.Header.Get("Content-Type") != "application/grpc" {
		t.Errorf("got %d %v", resp.StatusCode, resp.Header)
	}
	if r := s.lastRecord(t); r.Verdict != contract.UnknownOperation || r.Op != "" || s.stub.count() != 0 {
		t.Errorf("the record is %+v", r)
	}
}

func TestErrorsOfCalls(t *testing.T) {
	const one = "depots/north/crates/a"
	big := strings.Repeat("x", maxRequest)
	for name, tc := range map[string]struct {
		name      string // of the crate
		token     string
		answer    func(d *depot) http.HandlerFunc
		want      codes.Code
		message   string
		verdict   contract.Verdict
		status    int
		reasons   []string
		notJudged []string
	}{
		"the emulator's": {one, token, func(d *depot) http.HandlerFunc {
			return d.says(404, nil, map[string]any{"message": "none ä", "details": []any{map[string]any{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "GONE"}}})
		}, codes.NotFound, "none ä", contract.OK, 200, nil, nil},
		"one with trailers and a body": {one, token, func(*depot) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) {
				give(w, &codec.Response{Status: 200, Header: http.Header{"Content-Type": {"application/grpc"}}, Body: grpcwire.Frame(nil, nil), Trailer: http.Header{"Grpc-Status": {"9"}, "Grpc-Message": {"no"}}})
			}
		}, codes.FailedPrecondition, "no", contract.ResponseViolation, 200, []string{"response-violation: " + getCrate + ": res.body-invalid"}, nil},
		"a trailer that never comes": {one, token, func(*depot) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Trailer", "Grpc-Status")
				w.Header().Set("Content-Type", "application/grpc")
				_, _ = w.Write(grpcwire.Frame(nil, nil))
			}
		}, codes.Internal, "", contract.ResponseViolation, 200, []string{"response-violation: " + getCrate + ": res.header-missing at trailer/grpc-status"}, nil},
		"no handler": {one, token, func(d *depot) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set(contract.GapHeader, "not-implemented; op="+getCrate)
				d.says(501, nil, map[string]any{"message": "none"})(w, r)
			}
		}, codes.Unimplemented, "none", contract.NotImplemented, 200, []string{"not-implemented: " + getCrate}, nil},
		"a credential of elsewhere": {one, "Token-From-Elsewhere-0123456789", nil, codes.Unauthenticated, "harness: the credential", contract.RequestViolation, 0, []string{"request-violation: " + getCrate + ": req.foreign-credential"}, nil},
		"a connection that is cut": {one, token, func(*depot) http.HandlerFunc {
			return func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
		}, codes.Unavailable, "harness: the connection", "", 0, nil, []string{"emulator-disconnected, once"}},
		"one that is cut as planned": {one, token, func(*depot) http.HandlerFunc {
			return reply(200, "", contract.FaultHeader+": "+contract.FaultDisconnect)
		}, codes.Unavailable, "harness: the connection", "", 0, nil, nil},
		"a request that is too large": {big, token, nil, codes.ResourceExhausted, "harness: ", "", 0, nil, []string{"request-too-large, once"}},
		"an answer that is too large": {one, token, func(*depot) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, maxResponse+1)) }
		}, codes.ResourceExhausted, "harness: ", "", 0, nil, []string{"response-too-large, once"}},
	} {
		t.Run(name, func(t *testing.T) {
			d := startDepot(t)
			if tc.answer != nil {
				d.stub.does(tc.answer(d))
			}
			conn := d.dial(t, "TLS")
			ctx, cancel := context.WithTimeout(withToken(t.Context(), tc.token), time.Minute) // at debug a large body takes long under -race
			defer cancel()
			err := conn.Invoke(ctx, "/"+getCrate, d.message(t, getCrate, false, fmt.Sprintf(`{"name": %q}`, tc.name)), d.message(t, getCrate, true, `{}`))
			got := status.Convert(err)
			if got.Code() != tc.want || !strings.HasPrefix(got.Message(), tc.message) || len(got.Details()) != map[bool]int{true: 1}[name == "the emulator's"] {
				t.Errorf("the client has %v with %d details", err, len(got.Details()))
			}
			r := d.lastRecord(t)
			if r.Verdict != tc.verdict || (r.Response == nil) != (tc.status == 0) {
				t.Errorf("the record is %+v", r)
			}
			_ = conn.Close()
			if got := d.ends(t); !slices.Equal(got.NotJudged, tc.notJudged) || !slices.EqualFunc(got.Reasons, tc.reasons, strings.HasPrefix) {
				t.Errorf("got %+v", got)
			}
		})
	}
	d := startDepot(t)
	d.stub.Close()
	err := d.dial(t, "TLS").Invoke(signedIn(t.Context()), "/"+getCrate, d.message(t, getCrate, false, `{"name": "depots/north/crates/a"}`), d.message(t, getCrate, true, `{}`))
	if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), "emulator-unreachable") {
		t.Errorf("without an emulator: %v", err)
	}
}

// A message can be small and have more in it than the harness reads. Nobody made a mistake then: the exchange is not judged, as
// with one that is too large.
func TestACallOfTooManyMessages(t *testing.T) {
	const many = 1_300_000
	for name, tc := range map[string]struct {
		rest    bool
		request []byte
		want    string
	}{
		"an answer":           {want: "response-too-many-messages, once"},
		"an answer over REST": {rest: true, want: "response-too-many-messages, once"},
		"a request":           {request: bytes.Repeat([]byte{5<<3 | 2, 0}, many), want: "request-too-many-messages, once"},
	} {
		d := startDepot(t)
		d.stub.does(func(w http.ResponseWriter, r *http.Request) {
			if tc.rest {
				reply(http.StatusOK, `{"crates": [{}`+strings.Repeat(`,{}`, many)+`]}`)(w, r)
				return
			}
			give(w, &codec.Response{Status: 200, Header: http.Header{"Content-Type": {"application/grpc"}}, Body: grpcwire.Frame(nil, bytes.Repeat([]byte{1<<3 | 2, 0}, many)), Trailer: http.Header{"Grpc-Status": {"0"}}})
		})
		if tc.rest {
			if status, body, _ := d.call(t, "GET /v1/depots/north/crates"); status != http.StatusBadGateway || !strings.Contains(body, "response-too-many-messages") {
				t.Errorf("%s: the client has %d with %.100s", name, status, body)
			}
		} else {
			m := d.message(t, listCrates, false, `{"parent": "depots/north"}`)
			m.ProtoReflect().SetUnknown(tc.request)
			err := d.dial(t, "TLS").Invoke(signedIn(t.Context()), "/"+listCrates, m, d.message(t, listCrates, true, `{}`))
			if status.Code(err) != codes.ResourceExhausted || !strings.Contains(err.Error(), "too-many-messages") {
				t.Errorf("%s: the client has %v", name, err)
			}
		}
		if r := d.lastRecord(t); r.Verdict != "" || r.Response != nil || len(r.Findings) != 0 || tc.request != nil && d.stub.count() != 0 {
			t.Errorf("%s: the record is %+v", name, r)
		}
		if got := d.ends(t); !slices.Equal(got.NotJudged, []string{tc.want}) || len(got.Reasons) != 0 {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

// A credential of elsewhere fails the run also where the rest of the request is not judged.
func TestARealTokenBesideTooMuch(t *testing.T) {
	d := startDepot(t)
	m := d.message(t, listCrates, false, `{"parent": "depots/north"}`)
	m.ProtoReflect().SetUnknown(bytes.Repeat([]byte{5<<3 | 2, 0}, 1_300_000))
	err := d.dial(t, "TLS").Invoke(withToken(t.Context(), "Token-From-Elsewhere-0123456789"), "/"+listCrates, m, d.message(t, listCrates, true, `{}`))
	if r := d.lastRecord(t); status.Code(err) != codes.Unauthenticated || kinds(r) != contract.ReqForeignCredential || r.Verdict != contract.RequestViolation {
		t.Errorf("the client has %v, and the record is %+v", err, r)
	}
}

// A client can take a call back before all of its request is there, and its connection can end in the middle. That is no
// failure of the harness. What the call presented counts all the same.
func TestACallThatIsTakenBackInTheMiddle(t *testing.T) {
	for _, way := range ways {
		for _, how := range []string{"the call", "the connection"} {
			for name, reasons := range map[string][]string{token: nil, "Token-From-Elsewhere-0123456789": {"request-violation: " + getCrate + ": req.foreign-credential"}} {
				asked := make(asking, 1)
				d := startDepot(t, inMode(way), asked.watch)
				conn := d.dial(t, way)
				ctx, cancel := context.WithCancel(withToken(t.Context(), name))
				if _, err := conn.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true}, "/"+getCrate, grpc.WaitForReady(true)); err != nil {
					t.Fatal(err)
				}
				asked.wait(t)
				if how == "the connection" {
					_ = conn.Close()
				}
				cancel()
				got := d.ends(t)
				if all := d.records(t); len(all) != 1 || all[0].Error != contract.ClientGone || all[0].Op != getCrate {
					t.Errorf("%s, %s: %d records", way, how, len(all))
				}
				if len(got.NotJudged) != 0 || !slices.EqualFunc(got.Reasons, reasons, strings.HasPrefix) {
					t.Errorf("%s, %s: got %+v", way, how, got)
				}
				_ = conn.Close()
			}
		}
	}
}

// A well-known token in a message is a foreign credential, also where compression hides it.
func TestARealTokenInAMessage(t *testing.T) {
	for _, options := range [][]grpc.CallOption{nil, {grpc.UseCompressor("gzip")}} {
		d := startDepot(t)
		secret := strings.Repeat("a crate ", 50) + "ghp_" + strings.Repeat("a1B2", 9) // long enough to be compressed
		err := d.dial(t, "TLS").Invoke(signedIn(t.Context()), "/"+getCrate, d.message(t, getCrate, false, `{"name": "`+secret+`"}`), d.message(t, getCrate, true, `{}`), options...)
		if status.Code(err) != codes.Unauthenticated || !strings.Contains(kinds(d.lastRecord(t)), contract.ReqForeignCredential) || d.stub.count() != 0 {
			t.Errorf("%d options: got %v with %q", len(options), err, kinds(d.lastRecord(t)))
		}
	}
}

// Over HTTP/1.1 a small answer would lose its trailers without a word.
func TestTrailersOverHTTP1(t *testing.T) {
	d := startDepot(t)
	conn, err := net.Dial("tcp", d.Address())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	data, err := proto.Marshal(d.message(t, getCrate, false, `{"name": "depots/north/crates/a"}`))
	if err != nil {
		t.Fatal(err)
	}
	body := grpcwire.Frame(nil, data)
	if _, err := fmt.Fprintf(conn, "POST /%s HTTP/1.1\r\nHost: x\r\nContent-Type: application/grpc\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n%s", getCrate, token, len(body), body); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if frames, broken := grpcwire.Unframe(got); err != nil || broken != nil || len(frames) != 1 || resp.Trailer.Get("Grpc-Status") != "0" {
		t.Errorf("got %q with %v, %v", got, resp.Trailer, err)
	}
}

// The REST form of a method has errors as Google writes them, also those that the proxy gives itself.
func TestARefusalOverREST(t *testing.T) {
	d := startDepot(t)
	status, body, h := d.call(t, "GET /v1/depots/north/crates", "Authorization: Bearer Token-From-Elsewhere-0123456789")
	if status != 401 || body != `{"error":{"code":401,"message":"harness: the credential is not one that the emulator made","status":"UNAUTHENTICATED"}}` || !strings.HasPrefix(h.Get("Content-Type"), "application/json") {
		t.Errorf("got %d %s", status, body)
	}
	if r := d.lastRecord(t); r.Op != listCrates {
		t.Errorf("the record is %+v", r)
	}
}

// odd has a method that streams both ways, and says what the emulator refuses.
type odd struct {
	*protobuf.Codec
	match    codec.Match
	declares bool
}

func (o odd) Identify(*codec.Request) codec.Match { return o.match }
func (o odd) Declares(string, int) bool           { return o.declares }
func (odd) CheckRequest(*codec.Request, codec.Match) []codec.Finding {
	return []codec.Finding{{Kind: contract.ReqBodyInvalid, At: "body", Rule: "x"}}
}

func (odd) CheckResponse(*codec.Request, codec.Match, *codec.Response) []codec.Finding {
	return []codec.Finding{{Kind: contract.ResStatusUndeclared, At: "status", Rule: "x"}}
}

func TestWhichCallsAreAnsweredEarly(t *testing.T) {
	call, rest := &codec.Request{Header: http.Header{"Content-Type": {"application/grpc"}}}, &codec.Request{Header: http.Header{}}
	for name, tc := range map[string]struct {
		req   *codec.Request
		match codec.Match
		want  bool
	}{
		"one that streams both ways": {call, codec.Match{Op: "x", Status: codec.Unscoped, Stream: contract.StreamBidi}, true},
		"one that the client sends":  {call, codec.Match{Op: "x", Status: codec.Unscoped, Stream: contract.StreamClient}, true},
		"a stream of answers":        {call, codec.Match{Op: "x", Status: codec.Unscoped, Stream: contract.StreamServer}, false},
		"one of the scope":           {call, codec.Match{Op: "x", Status: codec.Scoped}, false},
		"one that nobody knows":      {call, codec.Match{}, true},
		"the same over REST":         {rest, codec.Match{}, false},
	} {
		if got := refusedEarly(&hostmap.Route{Codec: odd{match: tc.match}}, tc.req); got != tc.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

// An emulator refuses a broken request with INVALID_ARGUMENT, also where the plan has no such error. Then the request is the
// reason, and the status is no second one.
func TestARefusalThatNobodyDeclares(t *testing.T) {
	for declares, want := range map[bool]string{false: "req.body-invalid", true: "req.body-invalid res.status-undeclared"} {
		d := startDepot(t)
		d.stub.does(d.says(400, nil, map[string]any{"message": "no"}))
		for i := range d.routes {
			d.routes[i].Codec = odd{d.codec, codec.Match{Op: getCrate, Status: codec.Scoped}, declares}
		}
		err := d.dial(t, "TLS").Invoke(signedIn(t.Context()), "/"+getCrate, d.message(t, getCrate, false, `{}`), d.message(t, getCrate, true, `{}`))
		if got := kinds(d.lastRecord(t)); status.Code(err) != codes.InvalidArgument || got != want {
			t.Errorf("declared %v: got %q and %v", declares, got, err)
		}
	}
}

func TestStatusOf(t *testing.T) {
	for name, tc := range map[string]struct {
		media   string
		status  int
		header  http.Header
		trailer http.Header
		want    int
		body    string
	}{
		"a trailer":           {"application/grpc", 200, nil, http.Header{"Grpc-Status": {"3"}}, 400, ""},
		"a header":            {"application/grpc", 200, http.Header{"Grpc-Status": {"16"}}, nil, 401, ""},
		"a header and a body": {"application/grpc", 200, http.Header{"Grpc-Status": {"0"}}, nil, 500, "x"},
		"two":                 {"application/grpc", 200, nil, http.Header{"Grpc-Status": {"0", "5"}}, 500, ""},
		"OK":                  {"application/grpc+proto", 200, nil, http.Header{"Grpc-Status": {"0"}}, 200, ""},
		"none":                {"application/grpc", 200, nil, nil, 500, ""},
		"no code":             {"application/grpc", 200, nil, http.Header{"Grpc-Status": {"99"}}, 500, ""},
		"HTTP's own":          {"application/grpc", 503, http.Header{"Grpc-Status": {"3"}}, nil, 503, ""},
		"another media type":  {"application/json", 200, http.Header{"Grpc-Status": {"3"}}, nil, 200, ""},
		"REST with an answer": {"", 404, nil, nil, 404, ""},
	} {
		if got := statusOf(&report.Exchange{Request: &codec.Request{Header: http.Header{"Content-Type": {tc.media}}}}, &codec.Response{Status: tc.status, Header: tc.header, Trailer: tc.trailer, Body: []byte(tc.body)}); got != tc.want {
			t.Errorf("%s: got %d, want %d", name, got, tc.want)
		}
	}
}
