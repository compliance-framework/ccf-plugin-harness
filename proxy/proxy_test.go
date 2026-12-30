package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

const token = "emu_TokenTokenTokenTokenTokenToken01"

// stub is an emulator that answers what a test tells it to.
type stub struct {
	*httptest.Server
	mu       sync.Mutex
	info     string
	answer   http.HandlerFunc
	requests []*http.Request
	bodies   []string
}

func newStub(t *testing.T, folder *contract.Folder) *stub {
	t.Helper()
	s := &stub{info: fmt.Sprintf(`{"contract": 1, "kit": "0", "scopeSha256": %q, "lockSha256": %q}`, folder.ScopeSHA256, folder.LockSHA256)}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.URL.Path == contract.InfoPath {
			_, _ = io.WriteString(w, s.info)
			return
		}
		body, _ := io.ReadAll(r.Body)
		s.requests, s.bodies = append(s.requests, r), append(s.bodies, string(body))
		s.answer(w, r)
	}))
	t.Cleanup(s.Close)
	s.does(members)
	return s
}

func (s *stub) does(h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answer = h
}

func (s *stub) last(t *testing.T) *http.Request {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.requests) == 0 {
		t.Fatal("nothing reached the emulator")
	}
	return s.requests[len(s.requests)-1]
}

func (s *stub) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.requests)
}

func reply(status int, body string, headers ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		for _, line := range headers {
			name, value, _ := strings.Cut(line, ": ")
			w.Header().Set(name, value)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

var members = reply(200, "[]")

type setup struct {
	*Proxy
	stub   *stub
	folder *contract.Folder
	dir    string
	log    []string
}

// start runs a proxy on the reference contract before a stub. change can change its options.
func start(t *testing.T, change ...func(*Options)) *setup {
	t.Helper()
	folder, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	s := &setup{folder: folder, stub: newStub(t, folder), dir: filepath.Join(t.TempDir(), "out")}
	w, err := report.New(s.dir, report.Options{Scope: folder.Scope, Config: folder.Config, FailOn: "bar", Level: report.Debug, Cases: true})
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Folder: folder, Report: w, Upstream: s.stub.URL, Listen: "127.0.0.1:0", Log: func(line string) { s.log = append(s.log, line) }}
	for _, c := range change {
		c(&o)
	}
	if s.Proxy, err = Start(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.Close(ctx)
		_ = w.Close()
	})
	return s
}

// call sends "METHOD /path" to the proxy as the vendor's client would.
func (s *setup) call(t *testing.T, line string, headers ...string) (int, string, http.Header) {
	t.Helper()
	method, target, _ := strings.Cut(line, " ")
	req, err := http.NewRequest(method, s.URL()+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	for _, h := range headers {
		name, value, _ := strings.Cut(h, ": ")
		req.Header.Set(name, value)
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body), resp.Header
}

func (s *setup) records(t *testing.T) []*contract.Record {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(s.dir, contract.TranscriptFile))
	if err != nil {
		t.Fatal(err)
	}
	var out []*contract.Record
	for line := range strings.Lines(string(data)) {
		r, err := contract.ParseRecord("record.json", []byte(line))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func (s *setup) lastRecord(t *testing.T) *contract.Record {
	t.Helper()
	all := s.records(t)
	if len(all) == 0 {
		t.Fatal("there is no record")
	}
	return all[len(all)-1]
}

func (s *setup) judge(t *testing.T, failOn string) *report.Result {
	t.Helper()
	g, err := report.NewGate(failOn, "none")
	if err != nil {
		t.Fatal(err)
	}
	r, err := g.Judge(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	r.NotJudged = slices.DeleteFunc(r.NotJudged, func(why string) bool { return strings.HasPrefix(why, "the run did not end") }) // the test goes on
	return r
}

func kinds(r *contract.Record) string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Kind)
	}
	return strings.Join(out, " ")
}

const gap = "X-Emulator-Gap: not-implemented; op=orgs/list-members"

func TestVerdicts(t *testing.T) {
	s := start(t)
	notFound := `{"message": "Not Found", "documentation_url": "https://docs.github.com", "status": "404"}`
	for _, tc := range []struct {
		name    string
		line    string
		answer  http.HandlerFunc
		verdict contract.Verdict
		op      string
		kinds   string
	}{
		{"ok", "GET /orgs/a/members", members, contract.OK, "orgs/list-members", ""},
		{"an error that the plan lists", "GET /orgs/a/members", reply(404, notFound), contract.OK, "orgs/list-members", ""},
		{"unknown", "GET /orgs/a/sso", reply(404, notFound), contract.UnknownOperation, "", ""},
		{"unscoped", "GET /orgs/a/hooks", members, contract.UnscopedOperation, "orgs/list-webhooks", ""},
		{"no handler", "GET /orgs/a/members", reply(501, notFound, gap), contract.NotImplemented, "orgs/list-members", ""},
		{"a request", "GET /orgs/a/members?role=owner", members, contract.RequestViolation, "orgs/list-members", "req.param-invalid"},
		{"an answer", "GET /orgs/a/members", reply(200, `{}`), contract.ResponseViolation, "orgs/list-members", "res.body-invalid"},
		// When more than one holds, the first one decides.
		{"unknown with a gap", "GET /orgs/a/sso", reply(501, notFound, gap), contract.UnknownOperation, "", ""},
		{"unscoped with a bad parameter and a gap", "GET /orgs/a/hooks?per_page=abc", reply(501, notFound, gap), contract.UnscopedOperation, "orgs/list-webhooks", ""},
		{"no handler and a bad request", "GET /orgs/a/members?role=owner", reply(501, `{}`, gap), contract.NotImplemented, "orgs/list-members", "req.param-invalid"},
		{"a bad request and a bad answer", "GET /orgs/a/members?role=owner", reply(200, `{}`), contract.RequestViolation, "orgs/list-members", "req.param-invalid res.body-invalid"},
		// The specification has no status for a request that breaks it. That is no mistake of the emulator.
		{"a refusal that is not declared", "GET /orgs/a/teams?per_page=x", reply(422, notFound), contract.RequestViolation, "teams/list", "req.param-invalid"},
		{"another status", "GET /orgs/a/teams?per_page=x", reply(409, notFound), contract.RequestViolation, "teams/list", "req.param-invalid res.status-undeclared"},
		{"a refusal of a right request", "GET /orgs/a/teams", reply(422, notFound), contract.ResponseViolation, "teams/list", "res.status-undeclared"},
		{"a refusal where another is declared", "GET /orgs/a/members?role=owner", reply(400, notFound), contract.RequestViolation, "orgs/list-members", "req.param-invalid res.status-undeclared"},
	} {
		s.stub.does(tc.answer)
		s.call(t, tc.line)
		r := s.lastRecord(t)
		if r.Verdict != tc.verdict || r.Op != tc.op || kinds(r) != tc.kinds {
			t.Errorf("%s: got %s for %q with %q, want %s for %q with %q", tc.name, r.Verdict, r.Op, kinds(r), tc.verdict, tc.op, tc.kinds)
		}
	}
	if n := s.stub.count(); n != 15 {
		t.Errorf("%d requests reached the emulator, want all 15", n)
	}
}

// Every operation of the reference emulator lists a 401, so this one is asked directly.
func TestA401IsARefusalOfAWrongCredentialOnly(t *testing.T) {
	for kind, want := range map[string]bool{contract.ReqAuthShape: true, contract.ReqParamInvalid: false, "": false} {
		if got := refuses(nil, &report.Exchange{Findings: []contract.Finding{{Kind: kind}}}, http.StatusUnauthorized); got != want {
			t.Errorf("%q: got %v", kind, got)
		}
	}
}

func TestTheClientSeesTheEmulatorsAnswer(t *testing.T) {
	s := start(t)
	s.stub.does(reply(501, `{"a":  1}`, gap, "X-Other: x"))
	status, body, h := s.call(t, "GET /orgs/a%2Fb/members?role=all&x=%20", "X-Harness-Case: orgs/case", "X-Forwarded-Host: evil.example.com", "Accept-Encoding: br", "X-Custom: kept")
	if status != 501 || body != `{"a":  1}` || h.Get("X-Other") != "x" || h.Get(contract.GapHeader) == "" {
		t.Errorf("the client got %d %q %v", status, body, h)
	}
	r := s.stub.last(t)
	host := strings.TrimPrefix(s.URL(), "http://")
	if r.RequestURI != "/orgs/a%2Fb/members?role=all&x=%20" || r.Header.Get("X-Custom") != "kept" || r.Header.Get("Authorization") == "" {
		t.Errorf("the emulator got %s with %v", r.RequestURI, r.Header)
	}
	for name, want := range map[string]string{"X-Forwarded-Host": host, "X-Forwarded-Proto": "http", "X-Forwarded-Prefix": "", "X-Harness-Case": "", "Accept-Encoding": ""} {
		if got := r.Header.Get(name); got != want {
			t.Errorf("the emulator got %s: %q, want %q", name, got, want)
		}
	}
	if rec := s.lastRecord(t); rec.Case != "orgs/case" || rec.Request.Host != "api.github.com" || rec.Mode != "endpoint" || rec.Gap.Op != "orgs/list-members" {
		t.Errorf("the record is %+v", rec)
	}
}

func TestPublicURL(t *testing.T) {
	s := start(t, func(o *Options) { o.PublicURL = "https://proxy.example.com:8443/" })
	s.stub.does(reply(200, `[]`, `Link: <https://proxy.example.com:8443/orgs/a/members?page=2>; rel="next"`))
	s.call(t, "GET /orgs/a/members")
	if r := s.stub.last(t); r.Header.Get("X-Forwarded-Host") != "proxy.example.com:8443" || r.Header.Get("X-Forwarded-Proto") != "https" {
		t.Errorf("the emulator got %v", r.Header)
	}
	if r := s.lastRecord(t); r.Findings[0].Rule != "next on the last page" {
		t.Errorf("a link to the public address is judged as %+v", r.Findings)
	}
}

// Whatever a request names, the connection goes to the emulator.
func TestOnlyTheUpstreamIsDialed(t *testing.T) {
	var mu sync.Mutex
	dialed := map[string]int{}
	s := start(t, func(o *Options) {
		o.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			mu.Lock()
			dialed[address]++
			mu.Unlock()
			return new(net.Dialer).DialContext(ctx, network, address)
		}
	})
	addr := strings.TrimPrefix(s.URL(), "http://")
	for _, request := range []string{
		"GET /orgs/a/members HTTP/1.1\r\nHost: api.github.com\r\n",
		"GET /orgs/a/members HTTP/1.1\r\nHost: 169.254.169.254\r\n",
		"GET //api.github.com/orgs/a HTTP/1.1\r\nHost: api.github.com\r\n",
		"GET http://api.github.com/orgs/a HTTP/1.1\r\nHost: api.github.com\r\n",
		"GET http://" + addr + "/orgs/a HTTP/1.1\r\nHost: " + addr + "\r\n",
		"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n",
		"OPTIONS * HTTP/1.1\r\nHost: api.github.com\r\n",
	} {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, request+"Connection: close\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(conn); err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
	}
	want := strings.TrimPrefix(s.stub.URL, "http://")
	if len(dialed) != 1 || dialed[want] < 4 {
		t.Errorf("dialed %v, want only %s", dialed, want)
	}
	if got := s.judge(t, "none").Reasons; !slices.EqualFunc(got, []string{"run.escape: api.github.com:80, once", "run.escape: api.github.com:443, once"}, strings.HasPrefix) {
		t.Errorf("escapes: %q", got)
	}
}

// net/http answers these by itself. The run cannot be judged then, because it is not known what the client
// wanted.
func TestCallsThatNobodyCouldRead(t *testing.T) {
	for name, text := range map[string]string{
		"a path that is not escaped": "GET /orgs/100%/members HTTP/1.1\r\nHost: x\r\n\r\n",
		"the start of TLS":           "\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03",
		"a part of a request":        "GET /orgs/a/mem",
	} {
		s := start(t)
		s.call(t, "GET /orgs/a/members")
		conn, err := net.Dial("tcp", strings.TrimPrefix(s.URL(), "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }() // it stays open until the run has ended
		if _, err := io.WriteString(conn, text); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := s.judge(t, "none").NotJudged; !slices.Equal(got, []string{"request-not-readable, once"}) {
			t.Errorf("%s: got %q", name, got)
		}
	}
	s := start(t)
	conn, err := net.Dial("tcp", strings.TrimPrefix(s.URL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "OPTIONS * HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if answer, err := io.ReadAll(conn); err != nil || !strings.HasPrefix(string(answer), "HTTP/1.1 404") {
		t.Errorf("OPTIONS * is answered with %.40q, %v", answer, err)
	}
	if got := s.judge(t, "bar").Reasons; len(got) != 1 || !strings.HasPrefix(got[0], "unknown-operation: OPTIONS api.github.com*") && !strings.HasPrefix(got[0], "unknown-operation: OPTIONS *") {
		t.Errorf("got %q", got)
	}
}

func TestARequestThatEndsEarly(t *testing.T) {
	s := start(t)
	conn, err := net.Dial("tcp", strings.TrimPrefix(s.URL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "POST /orgs/a/members HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{"); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r := s.lastRecord(t); r.Error != "request-incomplete" || s.stub.count() != 0 {
		t.Errorf("got %+v", r)
	}
}

// A client that gives up does not take its call out of the report.
func TestAClientThatGivesUp(t *testing.T) {
	s := start(t)
	arrived, goOn := make(chan struct{}), make(chan struct{})
	s.stub.does(func(w http.ResponseWriter, _ *http.Request) {
		close(arrived)
		<-goOn
		members(w, nil)
	})
	ctx, cancel := context.WithCancel(t.Context())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL()+"/orgs/a/members?role=owner", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if resp, err := http.DefaultTransport.RoundTrip(req); err == nil {
			_ = resp.Body.Close()
			t.Error("the client has an answer")
		}
	}()
	<-arrived
	cancel()
	<-done
	time.Sleep(50 * time.Millisecond) // for the proxy to notice
	close(goOn)
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r := s.lastRecord(t); r.Verdict != contract.RequestViolation || r.Error != "" || r.Response == nil {
		t.Errorf("got %+v", r)
	}
}

func TestTheAdminAPIIsNotReached(t *testing.T) {
	s := start(t)
	paths := []string{"/_emu/info", "/_emu/reset", "//_emu/state", "/%5Femu/state", "/orgs/../_emu/state", "/orgs/%2e%2e/_emu/state", "/_EMU/state", "/_harness/other"}
	for _, path := range paths {
		if status, body, _ := s.call(t, "POST "+path); status != 404 || !strings.Contains(body, "the emulator's own addresses") {
			t.Errorf("%s: %d %s", path, status, body)
		}
	}
	if n := s.stub.count(); n != 0 {
		t.Errorf("%d requests reached the emulator", n)
	}
	if got := s.judge(t, "bar").Reasons; len(got) != len(paths) {
		t.Errorf("the calls are not all reported: %q", got)
	}
}

func TestUpgradeIsRefused(t *testing.T) {
	s := start(t)
	if status, _, _ := s.call(t, "GET /orgs/a/members", "Connection: Upgrade", "Upgrade: websocket"); status != 403 || s.stub.count() != 0 {
		t.Errorf("status %d, and %d requests reached the emulator", status, s.stub.count())
	}
	if r := s.lastRecord(t); r.Verdict != contract.UnknownOperation {
		t.Errorf("the verdict is %s", r.Verdict)
	}
}

// An emulator that is broken can answer with something that the specification has. It is still no answer of
// the vendor's, and the client's test may not see that.
func TestAnEmulatorThatFails(t *testing.T) {
	s := start(t)
	s.stub.does(reply(200, "[]", contract.ErrorHeader+": panic"))
	if status, body, _ := s.call(t, "GET /orgs/a/members"); status != 200 || body != "[]" {
		t.Errorf("the client gets %d %s", status, body)
	}
	if r := s.lastRecord(t); r.Error != "emulator-failed" || r.Verdict != "" || r.Response.Values.Headers[strings.ToLower(contract.ErrorHeader)][0] != "panic" {
		t.Errorf("got %+v", r)
	}
	s.stub.does(reply(200, "[]", contract.ErrorHeader+": panic at handlers/teams.go:42"))
	s.call(t, "GET /orgs/a/members")
	s.call(t, "GET /orgs/a/members")
	s.stub.does(reply(200, "[]", contract.ErrorHeader+": no hahaha/x")) // no kit says this
	s.call(t, "GET /orgs/a/members")
	s.stub.does(reply(200, "[]", contract.ErrorHeader+": message at handlers/teams.go:42: /teams/0/*: is no value of a.v1.State"))
	s.call(t, "GET /orgs/a/members")
	s.stub.does(reply(200, "[]", contract.ErrorHeader+": message at handlers/teams.go:43: hahaha: x")) // nor this
	s.call(t, "GET /orgs/a/members")
	got := s.judge(t, "none").NotJudged
	for i, want := range []string{"orgs/list-members: panic, once, first in record 1.", "orgs/list-members: panic at handlers/teams.go:42, 2 times, first in record 2.", "orgs/list-members: it does not say where, once, first in record 4.",
		"orgs/list-members: message at handlers/teams.go:42: /teams/0/*: is no value of a.v1.State, once, first in record 5.", "orgs/list-members: message at handlers/teams.go:43, once, first in record 6."} {
		if len(got) != 5 || !strings.HasPrefix(got[i], "emulator-failed: "+want) {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestWithoutAnAnswer(t *testing.T) {
	s := start(t)
	s.stub.does(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	if resp, err := http.Get(s.URL() + "/orgs/a/members"); err == nil {
		_ = resp.Body.Close()
		t.Errorf("a connection that the emulator cut gives the client %d", resp.StatusCode)
	}
	if r := s.lastRecord(t); r.Error != "emulator-disconnected" || r.Verdict != "" || r.Response != nil {
		t.Errorf("got %+v", r)
	}
	if n := s.stub.count(); n != 1 {
		t.Errorf("the request was sent %d times", n)
	}
	s.stub.Close()
	if status, body, _ := s.call(t, "GET /orgs/a/members"); status != 502 || !strings.Contains(body, "emulator-unreachable") {
		t.Errorf("got %d %s", status, body)
	}
	if got := s.judge(t, "none").NotJudged; !slices.Equal(got, []string{"emulator-disconnected, once", "emulator-unreachable, once"}) {
		t.Errorf("got %q", got)
	}
}

func TestAPlannedDisconnect(t *testing.T) {
	s := start(t)
	s.stub.does(reply(502, `{}`, "X-Emulator-Fault: disconnect"))
	req, err := http.NewRequest(http.MethodGet, s.URL()+"/orgs/a/members", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if resp, err := http.DefaultTransport.RoundTrip(req); err == nil {
		_ = resp.Body.Close()
		t.Errorf("the client gets %d", resp.StatusCode)
	}
	if r := s.lastRecord(t); r.Error != contract.DisconnectPlanned || r.Verdict != "" || r.Response != nil {
		t.Errorf("got %+v", r)
	}
	if got := s.judge(t, "bar"); len(got.NotJudged)+len(got.Reasons) != 0 {
		t.Errorf("got %+v", got)
	}
	// An operation that is not in the scope, or a gap, is reported as that.
	s.call(t, "GET /orgs/a/hooks")
	if r := s.lastRecord(t); r.Verdict != contract.UnscopedOperation {
		t.Errorf("got %+v", r)
	}
	s.stub.does(reply(501, `{}`, "X-Emulator-Fault: disconnect", gap))
	s.call(t, "GET /orgs/a/members")
	if r := s.lastRecord(t); r.Verdict != contract.NotImplemented {
		t.Errorf("got %+v", r)
	}
}

func TestLimits(t *testing.T) {
	s := start(t)
	big := strings.NewReader(strings.Repeat("x", maxRequest+1))
	resp, err := http.Post(s.URL()+"/orgs/a/members", "text/plain", big)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if r := s.lastRecord(t); resp.StatusCode != 413 || r.Error != "request-too-large" || s.stub.count() != 0 {
		t.Errorf("a large request: %d, %q", resp.StatusCode, r.Error)
	}
	s.stub.does(func(w http.ResponseWriter, _ *http.Request) {
		chunk := make([]byte, 1<<20)
		for range maxResponse>>20 + 1 {
			_, _ = w.Write(chunk)
		}
	})
	if status, _, _ := s.call(t, "GET /orgs/a/members"); status != 502 || s.lastRecord(t).Error != "response-too-large" {
		t.Errorf("a large answer: %d", status)
	}
}

func TestReady(t *testing.T) {
	s := start(t)
	ready := func(status int, want string) {
		t.Helper()
		got, body, _ := s.call(t, "GET /_harness/ready")
		var state map[string]string
		if err := json.Unmarshal([]byte(body), &state); err != nil || got != status || !strings.Contains(body, want) {
			t.Errorf("got %d %s, want %d and %q", got, body, status, want)
		}
	}
	good := s.stub.info
	set := func(info string) { s.stub.mu.Lock(); s.stub.info = info; s.stub.mu.Unlock() }
	ready(200, `"state":"ready"`)
	s.options.Run = "run-1"
	if _, _, header := s.call(t, "GET /_harness/ready"); header.Get(contract.RunHeader) != "run-1" {
		t.Errorf("it does not say which run it is: %v", header)
	}
	set(strings.Replace(good, `"contract": 1`, `"contract": 2`, 1))
	ready(503, "the emulator speaks contract 2 and this harness contract 1")
	set(strings.Replace(good, s.folder.ScopeSHA256, "x", 1))
	ready(503, "the emulator has another scope.json")
	s.options.OtherScope = true // judged by a whole plan, whose scope no emulator has
	ready(200, `"state":"ready"`)
	set(strings.Replace(good, s.folder.LockSHA256, "x", 1))
	ready(503, "the emulator has another spec.lock")
	s.options.Credentials = &Credentials{Creds: contract.Creds{Instance: "one"}}
	set(strings.Replace(good, `"contract": 1`, `"contract": 1, "instance": "other"`, 1))
	ready(503, "is not the one that wrote the file of --creds")
	set(`<html>`)
	ready(503, "does not answer as an emulator")
	s.stub.Close()
	ready(503, "emulator-unreachable")
	if n := len(s.records(t)); n != 0 {
		t.Errorf("ready is recorded %d times", n)
	}
}

func TestAReportThatCannotBeWritten(t *testing.T) {
	s := start(t)
	if err := os.RemoveAll(s.dir); err != nil {
		t.Fatal(err)
	}
	s.call(t, "GET /orgs/a/members")
	if err := s.Close(t.Context()); err == nil || !strings.Contains(err.Error(), "the reports are not complete") || len(s.log) != 1 {
		t.Errorf("got %v and %q", err, s.log)
	}
}

func TestStartRefusesAPublicURLThatIsNone(t *testing.T) {
	folder, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	for _, public := range []string{"proxy:18080", "http://proxy/x", "ftp://proxy"} {
		p, err := Start(t.Context(), Options{Folder: folder, Upstream: "http://127.0.0.1:1", PublicURL: public, Listen: "127.0.0.1:0"})
		if err == nil {
			_ = p.Close(t.Context())
		}
		if err == nil || !strings.Contains(err.Error(), "the public URL must be an address") {
			t.Errorf("%s: got %v", public, err)
		}
	}
}

// slow is an emulator that takes longer for its answer than anybody waits here.
func slow(_ http.ResponseWriter, r *http.Request) {
	select {
	case <-r.Context().Done():
	case <-time.After(time.Minute):
	}
}

// givesUp makes a call and takes it back when it has reached the emulator, however long that takes on a busy machine.
func (s *setup) givesUp(t *testing.T, c *http.Client, address string, emulator http.HandlerFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.stub.does(func(w http.ResponseWriter, r *http.Request) { cancel(); emulator(w, r) })
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if resp, err := c.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Error("the client has an answer")
	}
}

// overdue has what a run says of a call that nobody waits for any more, by what is asked for.
var overdue = map[string]struct {
	verdict contract.Verdict
	word    string
	fails   string
}{
	"/orgs/a/members":            {"", contract.ClientGone, ""},
	"/orgs/a/members?role=wrong": {"", contract.ClientGone, "request-violation: orgs/list-members: req.param-invalid"},
	"/orgs/a/hooks":              {contract.UnscopedOperation, "", "unscoped-operation: orgs/list-webhooks"},
	"/orgs/a/sso":                {contract.UnknownOperation, "", "unknown-operation: GET"},
}

// judgeOverdue ends the run and looks at its only call.
func (s *setup) judgeOverdue(t *testing.T, path string) {
	t.Helper()
	start, want := time.Now(), overdue[path]
	if err := s.Close(t.Context()); err != nil || time.Since(start) > 30*time.Second {
		t.Fatalf("%s: the end takes %v, %v", path, time.Since(start), err)
	}
	records, got := s.records(t), s.judge(t, "bar")
	if len(records) != 1 || records[0].Verdict != want.verdict || records[0].Error != want.word || records[0].Response != nil {
		t.Fatalf("%s: got %+v", path, records)
	}
	if len(got.NotJudged) != 0 || len(got.Reasons) != min(len(want.fails), 1) || want.fails != "" && !strings.HasPrefix(got.Reasons[0], want.fails) {
		t.Errorf("%s: got %+v, want %q", path, got, want.fails)
	}
}

// A client that gives up on a slow answer does what is right, and the run ends without it. What was wrong with
// the request is wrong all the same.
func TestAnAnswerThatNobodyWaitsFor(t *testing.T) {
	for path := range overdue {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			s := start(t, func(o *Options) { o.goneWait = 50 * time.Millisecond })
			s.givesUp(t, &http.Client{Transport: &http.Transport{}}, s.URL()+path, slow)
			s.judgeOverdue(t, path)
		})
	}
}

// One that still waits has its answer, and when the time is over first, the run is not judged.
func TestAnAnswerThatSomebodyWaitsFor(t *testing.T) {
	for limit, want := range map[time.Duration]bool{long: true, 200 * time.Millisecond: false} {
		s := start(t, func(o *Options) { o.goneWait = 10 * time.Millisecond })
		asked, answered := make(chan bool, 1), make(chan bool, 1)
		s.stub.does(func(w http.ResponseWriter, r *http.Request) { asked <- true; time.Sleep(time.Second); members(w, r) })
		go func() {
			resp, err := http.Get(s.URL() + "/orgs/a/members")
			if err == nil {
				_ = resp.Body.Close()
			}
			answered <- err == nil && resp.StatusCode == http.StatusOK
		}()
		<-asked
		ctx, cancel := context.WithTimeout(t.Context(), limit)
		if err := s.Close(ctx); (err == nil) != want || !want && !strings.Contains(err.Error(), "1 still wait") {
			t.Errorf("within %v: %v", limit, err)
		}
		cancel()
		if got := <-answered; got != want {
			t.Errorf("within %v: the client has an answer: %v", limit, got)
		}
	}
}
