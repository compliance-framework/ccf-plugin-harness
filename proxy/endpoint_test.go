package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// pool trusts the authority of a run.
func pool(s *setup) *x509.CertPool {
	out := x509.NewCertPool()
	out.AddCert(s.authority.cert)
	return out
}

// speaker is a client of the endpoint, over http or https, that speaks one version of HTTP.
func speaker(t *testing.T, s *setup, scheme string, version int) (*http.Client, string) {
	t.Helper()
	protocols := new(http.Protocols)
	protocols.SetHTTP1(version == 1)
	protocols.SetHTTP2(version == 2 && scheme == "https")
	protocols.SetUnencryptedHTTP2(version == 2 && scheme == "http")
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool(s)}, Protocols: protocols}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: long}, scheme + "://" + s.Address()
}

var speakers = []struct {
	scheme  string
	version int
}{{"http", 1}, {"http", 2}, {"https", 1}, {"https", 2}}

func TestTheEndpointSpeaksFourWays(t *testing.T) {
	s := start(t)
	for i, how := range speakers {
		c, base := speaker(t, s, how.scheme, how.version)
		for range 2 { // the second goes over the same connection
			status, major, err := get(t, c, base+"/orgs/a/members?per_page=2")
			if err != nil || status != 200 || major != how.version {
				t.Fatalf("%v: %d over HTTP/%d, %v", how, status, major, err)
			}
		}
		c.CloseIdleConnections()
		if r := s.stub.last(t); r.Header.Get("X-Forwarded-Proto") != how.scheme || r.Header.Get("X-Forwarded-Host") != s.Address() || r.ProtoMajor != 1 {
			t.Errorf("%v: the emulator got %s with %v", how, r.Proto, r.Header)
		}
		if all := s.records(t); len(all) != 2*i+2 || all[2*i+1].Mode != ModeEndpoint || all[2*i+1].Verdict != contract.OK {
			t.Errorf("%v: %d records, the last one %+v", how, len(all), all[len(all)-1])
		}
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := s.judge(t, "bar"); len(got.NotJudged)+len(got.Reasons) != 0 {
		t.Errorf("a clean run: %+v", got)
	}
}

// A client that does not trust the endpoint, or whose request nobody could read, is not lost without a word. One that opens
// a connection and does not need it is no such client.
func TestAConnectionToTheEndpointThatCameToNothing(t *testing.T) {
	shake := func(t *testing.T, s *setup, protocols ...string) net.Conn {
		t.Helper()
		c, err := tls.Dial("tcp", s.Address(), &tls.Config{RootCAs: pool(s), NextProtos: protocols})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	send := func(t *testing.T, c net.Conn, text string) {
		t.Helper()
		if _, err := io.WriteString(c, text); err != nil {
			t.Fatal(err)
		}
	}
	plain := func(t *testing.T, s *setup) net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", s.Address())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	used := func(t *testing.T, s *setup, scheme string) {
		t.Helper()
		c, base := speaker(t, s, scheme, 2)
		if status, _, err := get(t, c, base+"/orgs/a/members"); status != 200 {
			t.Errorf("got %d, %v", status, err)
		}
	}
	const settings = "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
	for name, tc := range map[string]struct {
		does func(t *testing.T, s *setup)
		want []string
	}{
		"a certificate that is refused": {func(t *testing.T, s *setup) {
			if _, err := tls.Dial("tcp", s.Address(), &tls.Config{RootCAs: x509.NewCertPool()}); err == nil {
				t.Error("the client trusts the authority")
			}
		}, []string{"tls-failed, once"}},
		"the same beside one that is used": {func(t *testing.T, s *setup) {
			used(t, s, "https")
			_, _ = tls.Dial("tcp", s.Address(), &tls.Config{RootCAs: x509.NewCertPool()})
		}, []string{"tls-failed, once"}},
		"what looks like TLS": {func(t *testing.T, s *setup) { send(t, plain(t, s), "\x16hello, hello") }, []string{"tls-failed, once"}},
		"a part of a handshake, and calls without TLS": {func(t *testing.T, s *setup) {
			used(t, s, "http")
			send(t, plain(t, s), "\x16\x03\x01\x00\xa5\x01")
		}, []string{"request-not-readable, once"}},
		"a part of a handshake, and calls with TLS": {func(t *testing.T, s *setup) {
			used(t, s, "https")
			send(t, plain(t, s), "\x16\x03\x01\x00\xa5\x01")
		}, nil},
		"no word in the TLS":                       {func(t *testing.T, s *setup) { _ = shake(t, s).Close() }, []string{"connection-without-request, once"}},
		"the same, and the connection stays":       {func(t *testing.T, s *setup) { shake(t, s, "h2") }, []string{"connection-without-request, once"}},
		"a spare connection":                       {func(t *testing.T, s *setup) { shake(t, s); used(t, s, "https") }, nil},
		"HTTP/2 without a request":                 {func(t *testing.T, s *setup) { send(t, shake(t, s, "h2"), preface+settings) }, nil},
		"the same without TLS":                     {func(t *testing.T, s *setup) { send(t, plain(t, s), preface+settings) }, nil},
		"a part of the preface":                    {func(t *testing.T, s *setup) { send(t, plain(t, s), preface[:10]) }, []string{"request-not-readable, once"}},
		"a request that cannot be read in the TLS": {func(t *testing.T, s *setup) { send(t, shake(t, s), bad) }, []string{"request-not-readable, once"}},
		"the same after a good one": {func(t *testing.T, s *setup) {
			send(t, shake(t, s), "GET /orgs/a/members HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer "+token+"\r\n\r\n"+bad)
		}, []string{"request-not-readable, once"}},
		"a stream whose header cannot be read": {func(t *testing.T, s *setup) {
			send(t, shake(t, s, "h2"), preface+settings+"\x00\x00\x01\x01\x05\x00\x00\x00\x01\xff")
		}, []string{"request-not-readable, once"}},
		"half a header, and nothing before it": {func(t *testing.T, s *setup) {
			send(t, shake(t, s, "h2"), preface+settings+"\x00\x00\x09\x01\x05\x00\x00\x00\x01\x82")
		}, []string{"request-not-readable, once"}},
		"half a header after a request": {func(t *testing.T, s *setup) { // its client took it back and left
			c := shake(t, s, "h2")
			head := "\x82\x87\x84\x41\x01x" // GET, https, / and a host
			send(t, c, preface+settings+"\x00\x00"+string(rune(len(head)))+"\x01\x05\x00\x00\x00\x01"+head)
			soon(t, "a record", func() bool { return len(s.records(t)) > 0 })
			send(t, c, "\x00\x00\x09\x01\x05\x00\x00\x00\x03\x82")
			_ = c.Close()
		}, nil},
		"nothing at all": {func(t *testing.T, s *setup) { _ = plain(t, s).Close() }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t)
			tc.does(t, s)
			if err := s.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := s.judge(t, "none"); !slices.Equal(got.NotJudged, tc.want) || len(got.Reasons) != 0 {
				t.Errorf("got %+v, want %q", got, tc.want)
			}
		})
	}
}

// Go's server refuses a request over HTTP/2 by itself and tells no handler. Its frames tell.
func TestTheEndpointCountsWhatTheServerRefuses(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		s := start(t)
		c, base := speaker(t, s, scheme, 2)
		for te, want := range map[string]int{"trailers": 200, "gzip": 400} {
			req, err := http.NewRequest(http.MethodGet, base+"/orgs/a/members", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Te", te)
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if _ = resp.Body.Close(); resp.StatusCode != want {
				t.Errorf("%s: %s is answered with %d", scheme, te, resp.StatusCode)
			}
		}
		c.CloseIdleConnections()
		if err := s.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := s.judge(t, "none").NotJudged; !slices.Equal(got, []string{"request-not-readable, once"}) {
			t.Errorf("%s: got %q", scheme, got)
		}
	}
}

// The same as TestCallsThatAreTakenBack, on the endpoint.
func TestCallsToTheEndpointThatAreTakenBack(t *testing.T) {
	for _, how := range speakers[1:] {
		t.Run(how.scheme+" "+string(rune('0'+how.version)), func(t *testing.T) {
			t.Parallel()
			for round := range 12 {
				s := start(t)
				c, base := speaker(t, s, how.scheme, how.version)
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

func TestTheCertificateOfTheEndpoint(t *testing.T) {
	a, err := newAuthority([]string{"api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(a.cert)
	check := func(leaf *tls.Certificate, name string) error {
		t.Helper()
		parsed, err := x509.ParseCertificate(leaf.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		_, err = parsed.Verify(x509.VerifyOptions{DNSName: name, Roots: roots})
		return err
	}
	own, err := a.machine()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"127.0.0.1", "::1", "localhost"} {
		if err := check(own, name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if again, _ := a.machine(); again != own || check(own, "api.example.com") == nil {
		t.Error("the endpoint has more than one certificate, or one for the vendor")
	}
	// Even with its key, the authority is worth nothing for another machine.
	for _, ip := range []net.IP{net.IPv4(127, 0, 0, 2), net.IPv4(10, 0, 0, 1), net.ParseIP("::2")} {
		leaf, err := a.sign("other", nil, []net.IP{ip})
		if err != nil {
			t.Fatal(err)
		}
		if wrong, ok := errors.AsType[x509.CertificateInvalidError](check(leaf, ip.String())); !ok || wrong.Reason != x509.CANotAuthorizedForThisName {
			t.Errorf("%s: got %v", ip, wrong)
		}
	}
	if leaf, err := a.sign("other", []string{"example.com"}, nil); err != nil || !strings.Contains(check(leaf, "example.com").Error(), "not permitted") {
		t.Errorf("example.com: %v", err)
	}
}

// A call goes on in the proxy when its client gave up, and Go's server has a limit for the calls of one connection. However
// many there are, none is lost.
func TestManyCallsOnOneConnection(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		s := start(t)
		hold := make(chan struct{})
		s.stub.does(func(w http.ResponseWriter, r *http.Request) { <-hold; members(w, r) })
		c, base := speaker(t, s, scheme, 2)
		for range 3 {
			var all sync.WaitGroup
			for range 200 {
				all.Go(func() {
					ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
					defer cancel()
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/orgs/a/members", nil)
					if err != nil {
						t.Error(err)
						return
					}
					req.Header.Set("Authorization", "Bearer "+token)
					if resp, err := c.Do(req); err == nil {
						_ = resp.Body.Close()
					}
				})
			}
			all.Wait()
		}
		close(hold)
		c.CloseIdleConnections()
		if err := s.closeWithin(t, time.Minute); err != nil {
			t.Fatal(err)
		}
		if got := s.judge(t, "bar"); len(got.NotJudged)+len(got.Reasons) != 0 {
			t.Errorf("%s: %+v, with %d records", scheme, got, len(s.records(t)))
		}
	}

	// A client can send calls before it has read what the server allows.
	s := start(t)
	c, err := net.Dial("tcp", strings.TrimPrefix(s.URL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	const calls = 600
	text := preface + frameOf(4, 0, 0, "")
	for i := range uint32(calls) {
		text += askForMembers(2*i+1, "x")
	}
	go func() { _, _ = io.Copy(io.Discard, c) }()
	if _, err := io.WriteString(c, text); err != nil {
		t.Fatal(err)
	}
	if err := s.closeWithin(t, time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := s.judge(t, "bar"); len(got.NotJudged)+len(got.Reasons) != 0 || len(s.records(t)) != calls {
		t.Errorf("at once: %+v, with %d records", got, len(s.records(t)))
	}
}

func TestACallToTheEndpointThatOutlivesTheDeadline(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		s := start(t)
		c, base := speaker(t, s, scheme, 2)
		s.outlives(t, c, base)
	}
}
