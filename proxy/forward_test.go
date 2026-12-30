package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
)

func forwarding(t *testing.T, mode string, more ...func(*Options)) (*setup, string) {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	mine := func(o *Options) { o.Mode, o.Forward, o.CAFile, o.Roots = mode, "127.0.0.1:0", ca, []byte("# roots") }
	return start(t, append(more, mine)...), ca
}

// client is one that has the proxy as its HTTPS_PROXY and trusts the run's authority.
func client(t *testing.T, s *setup, ca string, http2 bool) *http.Client {
	t.Helper()
	data, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) || !strings.HasPrefix(string(data), files.Mark+"# roots\n-----BEGIN") {
		t.Fatalf("the CA file is %.60q", data)
	}
	address, err := url.Parse(s.ForwardURL())
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(address), TLSClientConfig: &tls.Config{RootCAs: pool}, ForceAttemptHTTP2: http2}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: long}
}

// get gives the status and the major version of HTTP.
func get(t *testing.T, c *http.Client, address string) (status, major int, err error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, err = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.ProtoMajor, err
}

func TestForwardMode(t *testing.T) {
	s, ca := forwarding(t, ModeForward)
	for i, tc := range []struct {
		http2 bool
		major int
	}{{false, 1}, {true, 2}} {
		c := client(t, s, ca, tc.http2)
		for range 2 { // over HTTP/2 the second goes over the same connection
			status, major, err := get(t, c, "https://api.github.com/orgs/a/members?per_page=2")
			if err != nil || status != 200 || major != tc.major {
				t.Fatalf("case %d: %d over HTTP/%d, %v", i, status, major, err)
			}
		}
		r := s.stub.last(t)
		if r.Header.Get("X-Forwarded-Proto") != "https" || r.Header.Get("X-Forwarded-Host") != "api.github.com" || r.RequestURI != "/orgs/a/members?per_page=2" {
			t.Errorf("the emulator got %s with %v", r.RequestURI, r.Header)
		}
		if rec := s.lastRecord(t); rec.Mode != ModeForward || rec.Verdict != contract.OK || rec.Request.Host != "api.github.com" {
			t.Errorf("the record is %+v", rec)
		}
	}
	// The endpoint works beside it.
	if status, _, _ := s.call(t, "GET /orgs/a/members"); status != 200 || s.lastRecord(t).Mode != ModeEndpoint {
		t.Errorf("the endpoint answers %d", status)
	}
	if got := s.judge(t, "bar").Reasons; len(got) != 0 {
		t.Errorf("a clean run fails: %q", got)
	}
}

func TestForwardModeRefusesOtherHosts(t *testing.T) {
	s, ca := forwarding(t, ModeForward)
	c := client(t, s, ca, false)
	for _, address := range []string{"https://example.com/x", "https://sub.api.github.com/x", "https://api.github.com:8443/x", "http://api.github.com/orgs/a"} {
		if status, _, err := get(t, c, address); err == nil && status != 403 {
			t.Errorf("%s answers %d", address, status)
		}
	}
	// Another host behind a connection that was opened to the vendor's.
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/orgs/a", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "evil.example.com"
	resp, err := c.Do(req)
	if err != nil || resp.StatusCode != 403 {
		t.Errorf("a request for another host: %v, %v", resp, err)
	} else {
		_ = resp.Body.Close()
	}
	want := []string{
		"unknown-operation: CONNECT example.com:443, once", "unknown-operation: CONNECT sub.api.github.com:443, once", "unknown-operation: GET evil.example.com:443, once",
		"run.escape: example.com:443", "run.escape: sub.api.github.com:443", "run.escape: api.github.com:8443", "run.escape: api.github.com:80", "run.escape: evil.example.com:443",
	}
	if got := s.judge(t, "bar").Reasons; !slices.EqualFunc(got, want, strings.HasPrefix) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if n := s.stub.count(); n != 0 {
		t.Errorf("%d requests reached the emulator", n)
	}
}

// In endpoint mode whatever reaches the forward listener missed the endpoint, the vendor's hosts too.
func TestTheTrap(t *testing.T) {
	s, ca := forwarding(t, ModeEndpoint)
	c := client(t, s, ca, true)
	for _, address := range []string{"https://api.github.com/orgs/a", "https://api.github.com/orgs/b", "https://example.com/"} {
		if _, _, err := get(t, c, address); err == nil {
			t.Errorf("%s was answered", address)
		}
	}
	want := []string{"run.escape: api.github.com:443, 2 times", "run.escape: example.com:443, once"}
	if got := s.judge(t, "none").Reasons; !slices.EqualFunc(got, want, strings.HasPrefix) {
		t.Errorf("got %q, want %q", got, want)
	}
	if n := s.stub.count(); n != 0 || len(s.records(t)) != 0 {
		t.Errorf("%d requests reached the emulator", n)
	}
}

// A client that speaks TLS to the listener directly sends no request that names a host.
func TestAConnectionWithoutARequestIsAnEscape(t *testing.T) {
	s, _ := forwarding(t, ModeEndpoint)
	address := strings.TrimPrefix(s.ForwardURL(), "http://")
	if _, err := tls.Dial("tcp", address, &tls.Config{ServerName: "api.github.com"}); err == nil {
		t.Error("the listener speaks TLS")
	}
	conn, err := net.Dial("tcp", address) // one that sends nothing is a check whether the port is open
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	soon(t, "a reason", func() bool { return len(s.judge(t, "none").Reasons) > 0 })
	if got := s.judge(t, "none").Reasons; len(got) != 1 || !strings.HasPrefix(got[0], "run.escape: unknown, once") {
		t.Errorf("got %q", got)
	}
}

// Whatever a client brings to the trap is an escape, also when the run ends before anybody read it, or
// while the connection is still open.
func TestAnEscapeAtTheEnd(t *testing.T) {
	const hello = "\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03"
	for name, tc := range map[string]struct {
		text  string
		stays bool
		want  string
	}{
		"the start of TLS":                {hello, false, "run.escape: unknown, once"},
		"the start of TLS, and it stays":  {hello, true, "run.escape: unknown, once"},
		"a part of a request":             {"CONNECT api.gi", true, "run.escape: unknown, once"},
		"OPTIONS * on one that is kept":   {"OPTIONS * HTTP/1.1\r\nHost: api.github.com\r\n\r\n", true, "run.escape: api.github.com:443, once"},
		"nothing, a look whether it runs": {"", true, ""},
	} {
		for range 3 {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				s, _ := forwarding(t, ModeEndpoint)
				conn, err := net.Dial("tcp", strings.TrimPrefix(s.ForwardURL(), "http://"))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(conn, tc.text); err != nil {
					t.Fatal(err)
				}
				if tc.stays {
					defer func() { _ = conn.Close() }()
				} else {
					_ = conn.Close()
				}
				if err := s.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
				got := s.judge(t, "none").Reasons
				if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || !strings.HasPrefix(got[0], tc.want)) {
					t.Errorf("got %q, want %q", got, tc.want)
				}
			})
		}
	}
}

// tunnelTo opens a connection to one of the vendor's hosts through the proxy.
func tunnelTo(t *testing.T, s *setup, host string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(s.ForwardURL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := io.WriteString(conn, "CONNECT "+host+":443 HTTP/1.1\r\nHost: "+host+":443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, len("HTTP/1.1 200 Connection established\r\n\r\n"))
	if _, err := io.ReadFull(conn, answer); err != nil || !strings.HasPrefix(string(answer), "HTTP/1.1 200") {
		t.Fatalf("%q, %v", answer, err)
	}
	return conn
}

// A client that does not trust the run's authority, or pins, makes no call. The run is not judged then.
func TestATunnelThatCameToNothing(t *testing.T) {
	const host = "api.github.com"
	trusting := func(t *testing.T, ca string, protocols ...string) *tls.Config {
		t.Helper()
		data, err := os.ReadFile(ca)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(data)
		return &tls.Config{ServerName: host, RootCAs: pool, NextProtos: protocols}
	}
	shake := func(t *testing.T, conn net.Conn, config *tls.Config) *tls.Conn {
		t.Helper()
		c := tls.Client(conn, config)
		if err := c.HandshakeContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		return c
	}
	for name, tc := range map[string]struct {
		does func(t *testing.T, s *setup, ca string)
		want []string
	}{
		"a certificate that is refused": {func(t *testing.T, s *setup, _ string) {
			if err := tls.Client(tunnelTo(t, s, host), &tls.Config{ServerName: host}).HandshakeContext(t.Context()); err == nil {
				t.Error("the client trusts the authority")
			}
		}, []string{"tls-failed, once"}},
		"something that is no TLS": {func(t *testing.T, s *setup, _ string) { _, _ = io.WriteString(tunnelTo(t, s, host), "hello") }, []string{"tls-failed, once"}},
		"a pin that does not fit":  {func(t *testing.T, s *setup, ca string) { _ = shake(t, tunnelTo(t, s, host), trusting(t, ca)).Close() }, []string{"tunnel-without-request, once"}},
		"no word at all":           {func(t *testing.T, s *setup, _ string) { tunnelTo(t, s, host) }, []string{"tunnel-without-request, once"}},
		"a spare connection": {func(t *testing.T, s *setup, ca string) {
			shake(t, tunnelTo(t, s, host), trusting(t, ca))
			if status, _, err := get(t, client(t, s, ca, false), "https://"+host+"/orgs/a/members"); status != 200 {
				t.Errorf("got %d, %v", status, err)
			}
		}, nil},
		"a path that is not escaped": {func(t *testing.T, s *setup, ca string) {
			for _, path := range []string{"/orgs/a/members", "/orgs/100%/members"} {
				c := shake(t, tunnelTo(t, s, host), trusting(t, ca))
				if _, err := io.WriteString(c, "GET "+path+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				resp, err := http.ReadResponse(bufio.NewReader(c), nil)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		}, []string{"request-not-readable, once"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, ca := forwarding(t, ModeForward)
			tc.does(t, s, ca)
			if err := s.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := s.judge(t, "none"); !slices.Equal(got.NotJudged, tc.want) || len(got.Reasons) != 0 {
				t.Errorf("got %+v, want %q", got, tc.want)
			}
		})
	}
}

// A client library can connect when it is made, and Google's do. Each host has a client of its own, and one that is not used
// is no reason to doubt a run in which others were. A client that speaks HTTP/2 inside the TLS trusts the authority; one that
// says nothing can have refused it.
func TestAClientThatIsReadyAndCallsNothing(t *testing.T) {
	const idle, used = "api.github.com", "other.example.com"
	for name, tc := range map[string]struct {
		says  string
		calls bool
		want  []string
	}{
		"beside a call to another host":            {preface + frameOf(4, 0, 0, ""), true, nil},
		"alone":                                    {preface + frameOf(4, 0, 0, ""), false, []string{"tunnel-without-request, once"}},
		"silent, beside a call to another host":    {"", true, []string{"tunnel-without-request, once"}},
		"half a header, and a call somewhere else": {preface + frameOf(4, 0, 0, "") + askForMembers(1, idle)[:20], true, []string{"tunnel-without-request, once"}},
	} {
		s, ca := forwarding(t, ModeForward, func(o *Options) {
			o.Folder.Config.Routes = append(o.Folder.Config.Routes, contract.Route{Spec: o.Folder.Config.Routes[0].Spec, Hosts: []string{used}, Prefix: "/"})
		})
		c := tls.Client(tunnelTo(t, s, idle), &tls.Config{RootCAs: pool(s), ServerName: idle, NextProtos: []string{"h2"}})
		if err := c.HandshakeContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(c, tc.says); err != nil {
			t.Fatal(err)
		}
		if tc.calls {
			if status, _, err := get(t, client(t, s, ca, true), "https://"+used+"/orgs/a/members"); status != 200 {
				t.Errorf("got %d, %v", status, err)
			}
		}
		if err := s.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := s.judge(t, "none"); !slices.Equal(got.NotJudged, tc.want) || len(got.Reasons) != 0 {
			t.Errorf("%s: got %+v, want %q", name, got, tc.want)
		}
	}
}

// Go's server answers some requests over HTTP/2 by itself. They are not lost among good ones on the same
// connection, and a client that gives up a good one is not taken for one.
func TestARequestThatTheServerRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		te   string
		want []string
	}{"one that it takes": {"trailers", nil}, "one that it refuses": {"gzip", []string{"request-not-readable, once"}}} {
		s, ca := forwarding(t, ModeForward)
		c := client(t, s, ca, true)
		send := func(ctx context.Context, te string) int {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/orgs/a/members", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Te", te)
			resp, err := c.Do(req)
			if err != nil {
				return 0
			}
			_ = resp.Body.Close()
			return resp.StatusCode
		}
		var together sync.WaitGroup
		for i := range 7 {
			if send(t.Context(), "trailers") != 200 {
				t.Errorf("%s: a good request fails", name)
			}
			together.Go(func() {
				ctx, cancel := context.WithCancel(t.Context())
				if i%2 == 0 {
					cancel()
				}
				defer cancel()
				send(ctx, "trailers")
			})
		}
		if status := send(t.Context(), tc.te); (status == 200) != (tc.want == nil) {
			t.Errorf("%s: got %d", name, status)
		}
		together.Wait()
		c.CloseIdleConnections()
		if err := s.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := s.judge(t, "none"); !slices.Equal(got.NotJudged, tc.want) || len(got.Reasons) != 0 {
			t.Errorf("%s: got %+v, want %q", name, got, tc.want)
		}
	}
}

// Of a second request in a tunnel over HTTP/1.1 nobody would hear when it cannot be read. So there is none.
func TestATunnelTakesOneRequest(t *testing.T) {
	s, ca := forwarding(t, ModeForward)
	data, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(data)
	c := tls.Client(tunnelTo(t, s, "api.github.com"), &tls.Config{ServerName: "api.github.com", RootCAs: pool})
	if _, err := io.WriteString(c, "GET /orgs/a/members HTTP/1.1\r\nHost: api.github.com\r\n\r\n"+"GET /100%/a HTTP/1.1\r\nHost: api.github.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	answers := bufio.NewReader(c)
	resp, err := http.ReadResponse(answers, nil)
	if err != nil || !resp.Close {
		t.Fatalf("the client is not told that the connection ends: %+v, %v", resp, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if more, _ := io.ReadAll(answers); len(more) != 0 {
		t.Errorf("a request that nobody heard of was answered: %q", more)
	}
}

// What a plugin does with an errgroup: calls side by side, and one of them takes back all others, in whatever
// moment they are. That is no failure of the harness, and no run may end undecided for it.
func TestCallsThatAreTakenBack(t *testing.T) {
	for _, mode := range []string{"endpoint", "HTTP/1.1", "HTTP/2"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			for round := range 12 {
				s, ca := forwarding(t, ModeForward)
				c, base := client(t, s, ca, mode == "HTTP/2"), "https://api.github.com"
				if mode == "endpoint" {
					c, base = &http.Client{Transport: &http.Transport{}}, s.URL()
				}
				ctx, cancel := context.WithCancel(t.Context())
				var all sync.WaitGroup
				var calls atomic.Int32
				for range 8 {
					all.Go(func() {
						for ctx.Err() == nil && calls.Load() < 60 {
							req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/orgs/a/members", nil)
							if err != nil {
								t.Error(err)
								return
							}
							req.Header.Set("Authorization", "Bearer "+token)
							resp, err := c.Do(req)
							if calls.Add(1) == int32(round*2+1) {
								cancel()
							}
							if err == nil {
								_, _ = io.Copy(io.Discard, resp.Body)
								_ = resp.Body.Close()
							}
						}
					})
				}
				all.Wait()
				cancel()
				c.CloseIdleConnections()
				if err := s.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
				if got := s.judge(t, "bar"); len(got.NotJudged)+len(got.Reasons) != 0 {
					t.Fatalf("round %d: %+v", round, got)
				}
			}
		})
	}
}

// A call that the client gave up is judged all the same, also when its connection is gone and the run ends.
func TestACallThatIsStillUnderWay(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		s, ca := forwarding(t, ModeForward)
		c := client(t, s, ca, http2)
		s.givesUp(t, c, "https://api.github.com/orgs/a/members", func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(400 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "[]")
		})
		c.CloseIdleConnections()
		if err := s.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if records := s.records(t); len(records) != 1 || records[0].Verdict != contract.OK {
			t.Errorf("HTTP/2 %v: %d records", http2, len(records))
		}
	}
}

// The same as in endpoint mode: over HTTP/2 the connection goes on without the call, and over HTTP/1.1 it ends.
func TestAnAnswerThatNobodyWaitsForInATunnel(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		for path := range overdue {
			t.Run(fmt.Sprintf("HTTP/2 %v, %s", http2, path), func(t *testing.T) {
				t.Parallel()
				s, ca := forwarding(t, ModeForward, func(o *Options) { o.goneWait = 50 * time.Millisecond })
				s.givesUp(t, client(t, s, ca, http2), "https://api.github.com"+path, slow)
				s.judgeOverdue(t, path)
			})
		}
	}
}

// When the time of the end is over first, that is an error, and no run without the call.
func TestTheEndOfARunIsNotTooLate(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		s, ca := forwarding(t, ModeForward)
		s.givesUp(t, client(t, s, ca, http2), "https://api.github.com/orgs/a/members", slow)
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		if err := s.Close(ctx); err == nil || !strings.Contains(err.Error(), "1 still wait") {
			t.Errorf("HTTP/2 %v: %v", http2, err)
		}
		cancel()
	}
}

// The server can call a connection idle before the handler of a call that was taken back begins. The end of
// the run does not wait for such a connection until its patience is over.
func TestAHandlerThatBeginsLate(t *testing.T) {
	s, ca := forwarding(t, ModeForward)
	for _, server := range s.servers {
		right := server.Handler
		server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Has("page") {
				time.Sleep(200 * time.Millisecond)
			}
			right.ServeHTTP(w, r)
		})
	}
	c := client(t, s, ca, true)
	for _, query := range []string{"", "?page=1"} {
		ctx, cancel := context.WithCancel(t.Context())
		if query != "" {
			time.AfterFunc(50*time.Millisecond, cancel)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/orgs/a/members"+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if resp, err := c.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		cancel()
	}
	time.Sleep(400 * time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), long)
	defer cancel()
	if err := s.Close(ctx); err != nil {
		t.Errorf("the end: %v", err)
	}
	if got := s.judge(t, "bar"); len(got.NotJudged)+len(got.Reasons) != 0 {
		t.Errorf("got %+v", got)
	}
}

// curl sends such a path as it is, over HTTP/2 too, where no request comes of it.
func TestAnUnescapedPathOverHTTP2(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("there is no curl")
	}
	if version, _ := exec.CommandContext(t.Context(), curl, "--version").Output(); !strings.Contains(string(version), "HTTP2") {
		t.Skip("curl has no HTTP/2")
	}
	s, ca := forwarding(t, ModeForward)
	for _, path := range []string{"orgs/a/members", "orgs/100%/members"} {
		_ = exec.CommandContext(t.Context(), curl, "-sS", "--http2", "--cacert", ca, "-x", s.ForwardURL(), "-H", "Authorization: Bearer "+token, "https://api.github.com/"+path).Run()
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := s.judge(t, "none"); !slices.Equal(got.NotJudged, []string{"request-not-readable, once"}) || len(s.records(t)) != 2 {
		t.Errorf("got %+v with %d records", got, len(s.records(t)))
	}
}

func TestCurlThroughTheProxy(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("there is no curl")
	}
	s, ca := forwarding(t, ModeForward)
	out, err := exec.CommandContext(t.Context(), curl, "-sS", "--cacert", ca, "-x", s.ForwardURL(), "-H", "Authorization: Bearer "+token,
		"-w", " %{http_code}", "https://api.github.com/orgs/a/members").CombinedOutput()
	if err != nil || string(out) != "[] 200" {
		t.Errorf("curl on %s: %v %s", runtime.GOOS, err, out)
	}
}

func TestTheTunnelReadsWhatWasSentEarly(t *testing.T) {
	s, ca := forwarding(t, ModeForward)
	conn, err := net.Dial("tcp", strings.TrimPrefix(s.ForwardURL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	pool := x509.NewCertPool()
	data, err := os.ReadFile(ca)
	if err != nil || !pool.AppendCertsFromPEM(data) {
		t.Fatal(err)
	}
	early := &earlyConn{Conn: conn, first: "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n"}
	early.reader = bufio.NewReader(conn)
	c := tls.Client(early, &tls.Config{ServerName: "api.github.com", RootCAs: pool})
	ctx, cancel := context.WithTimeout(t.Context(), long)
	defer cancel()
	if err := c.HandshakeContext(ctx); err != nil {
		t.Errorf("a client that does not wait for the answer to CONNECT: %v", err)
	}
}

// earlyConn sends CONNECT together with the start of TLS, and drops the answer to CONNECT.
type earlyConn struct {
	net.Conn
	first    string
	reader   *bufio.Reader
	answered bool
}

func (c *earlyConn) Write(b []byte) (int, error) {
	first := c.first
	c.first = ""
	n, err := c.Conn.Write(append([]byte(first), b...))
	return n - len(first), err
}

func (c *earlyConn) Read(b []byte) (int, error) {
	if !c.answered {
		c.answered = true
		for line := ""; line != "\r\n"; {
			var err error
			if line, err = c.reader.ReadString('\n'); err != nil {
				return 0, err
			}
		}
	}
	return c.reader.Read(b)
}
