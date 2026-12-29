package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
)

func TestMain(m *testing.M) { offline.Main(m) }

func TestNewUpstream(t *testing.T) {
	for _, tc := range []struct {
		address string
		private bool
		dialed  string // what is dialed, or the error
	}{
		{"http://127.0.0.1:18090", false, "127.0.0.1:18090"},
		{"http://127.0.0.1", false, "127.0.0.1:80"},
		{"http://localhost:18090/", false, "127.0.0.1:18090"},
		{"http://[::1]:18090", false, "[::1]:18090"},
		{"http://10.1.2.3:18090", true, "10.1.2.3:18090"},
		{"http://10.1.2.3:18090", false, "is not on this machine"},
		{"http://169.254.169.254", true, "is not on this machine"}, // link-local, where clouds keep credentials
		{"http://140.82.112.5", true, "is not on this machine"},
		{"http://0.0.0.0:18090", true, "is not on this machine"},
		{"https://127.0.0.1:18090", false, "the upstream must be the address"},
		{"http://127.0.0.1:18090/x", false, "the upstream must be the address"},
		{"http://user@127.0.0.1", false, "the upstream must be the address"},
		{"127.0.0.1:18090", false, "the upstream must be the address"},
	} {
		u, err := newUpstream(t.Context(), tc.address, tc.private, nil)
		if err != nil {
			if !strings.Contains(err.Error(), tc.dialed) {
				t.Errorf("%s: got %v, want %q", tc.address, err, tc.dialed)
			}
		} else if u.address != tc.dialed {
			t.Errorf("%s: dials %s, want %q", tc.address, u.address, tc.dialed)
		}
	}
}

func TestSend(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Answer", "yes")
		w.WriteHeader(http.StatusTeapot)
		_, _ = fmt.Fprintf(w, "%s %s %s %s", r.Method, r.RequestURI, r.Header.Get("X-Name"), body)
	}))
	// Another host in the address: the connection goes to the one that was resolved.
	u, err := newUpstream(t.Context(), server.URL, false, new(net.Dialer).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	u.url.Host = "api.example.com"
	req := &codec.Request{Method: "PUT", Path: "/a%2Fb/c", RawQuery: "q=%20", Body: []byte("body")}
	resp, err := u.send(t.Context(), req, http.Header{"X-Name": {"value"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := "PUT /a%2Fb/c?q=%20 value body"; resp.Status != http.StatusTeapot || string(resp.Body) != want || resp.Header.Get("X-Answer") != "yes" {
		t.Errorf("got %d %q %v, want %q", resp.Status, resp.Body, resp.Header, want)
	}
	late, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if _, err := u.send(late, req, http.Header{}); !errors.Is(err, errTimeout) && !errors.Is(err, ErrUnreachable) {
		t.Errorf("a deadline gives %v", err)
	}
	server.Close()
	if _, err := u.send(t.Context(), req, http.Header{}); !errors.Is(err, ErrUnreachable) {
		t.Errorf("a server that is gone gives %v", err)
	}
}

// An answer that ends inside its body is no answer, however its length was given.
func TestAnAnswerThatIsCut(t *testing.T) {
	for name, raw := range map[string]string{
		"before its first byte":   "",
		"in its header":           "HTTP/1.1 200 OK\r\nContent-Le",
		"in a body with a length": "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n[1, 2",
		"in a body in chunks":     "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n[1, \r\n",
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = io.WriteString(conn, raw)
			_ = conn.Close()
		}))
		u, err := newUpstream(t.Context(), server.URL, false, new(net.Dialer).DialContext)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := u.send(t.Context(), &codec.Request{Method: "GET", Path: "/a"}, http.Header{}); !errors.Is(err, errDisconnected) {
			t.Errorf("%s: got %+v, %v", name, resp, err)
		}
		server.Close()
	}
}

func TestForwardedHeader(t *testing.T) {
	in := http.Header{
		"Authorization": {"Bearer x"}, "Connection": {"Keep-Alive, X-Hop"}, "X-Hop": {"1"}, "Te": {"trailers"}, "Accept-Encoding": {"gzip"},
		"Proxy-Authorization": {"x"}, "X-Harness-Case": {"x"}, "X-Forwarded-For": {"x"}, "X-Forwarded-Prefix": {"x"}, "Forwarded": {"x"},
	}
	got := forwardedHeader(in, &url.URL{Scheme: "http", Host: "127.0.0.1:1", Path: "/uploads"})
	want := map[string]string{"Authorization": "Bearer x", "X-Forwarded-Proto": "http", "X-Forwarded-Host": "127.0.0.1:1", "X-Forwarded-Prefix": "/uploads"}
	for name := range got {
		if name != "User-Agent" && got.Get(name) != want[name] {
			t.Errorf("%s is %q, want %q", name, got.Get(name), want[name])
		}
		delete(want, name)
	}
	if len(want) > 0 || len(in) != 10 {
		t.Errorf("missing %v, or the client's own headers were changed: %v", want, in)
	}
}

func TestClassify(t *testing.T) {
	fail := func(kind string) contract.Finding { return contract.Finding{Kind: kind, Level: contract.LevelFail} }
	recorded := contract.Finding{Kind: contract.ReqParamInvalid, Level: contract.LevelRecord}
	req, res := fail(contract.ReqParamInvalid), fail(contract.ResBodyInvalid)
	for _, tc := range []struct {
		status   codec.MatchStatus
		gap      bool
		findings []contract.Finding
		want     contract.Verdict
	}{
		{codec.Unknown, true, []contract.Finding{req, res}, contract.UnknownOperation},
		{codec.Unscoped, true, []contract.Finding{req, res}, contract.UnscopedOperation},
		{codec.Scoped, true, []contract.Finding{req, res}, contract.NotImplemented},
		{codec.Scoped, false, []contract.Finding{res, req}, contract.RequestViolation},
		{codec.Scoped, false, []contract.Finding{recorded, res}, contract.ResponseViolation},
		{codec.Scoped, false, []contract.Finding{recorded}, contract.OK},
		{codec.Scoped, false, nil, contract.OK},
	} {
		if got := classify(tc.status, tc.gap, tc.findings); got != tc.want {
			t.Errorf("%+v: got %s", tc, got)
		}
	}
}

func TestLevels(t *testing.T) {
	got := levels([]codec.Finding{{Kind: contract.ResPagination, At: "body", Rule: "x"}})
	if len(got) != 1 || got[0] != (contract.Finding{Kind: contract.ResPagination, Level: contract.LevelFail, At: "body", Rule: "x"}) {
		t.Errorf("got %+v", got)
	}
}
