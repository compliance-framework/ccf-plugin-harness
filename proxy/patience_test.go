package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// clientEnd is the client's end of a call, and its connection. It keeps when it was told to end.
type clientEnd struct {
	http.ResponseWriter
	net.Conn
	begin       time.Time
	read, write time.Duration   // since begin; 0: never
	shut        []time.Duration // each time that it was closed
}

func (q *clientEnd) Write(b []byte) (int, error)      { return len(b), nil }
func (q *clientEnd) Header() http.Header              { return http.Header{} }
func (q *clientEnd) SetReadDeadline(time.Time) error  { q.read = time.Since(q.begin); return nil }
func (q *clientEnd) SetWriteDeadline(time.Time) error { q.write = time.Since(q.begin); return nil }
func (q *clientEnd) Close() error                     { q.shut = append(q.shut, time.Since(q.begin)); return nil }

// How long the end of a run waits, by a clock of its own: to the moment, and however busy the machine is.
func TestHowLongTheEndWaits(t *testing.T) {
	const second = time.Second // the patience
	type takes struct {
		every time.Duration
		times int
	}
	for name, tc := range map[string]struct {
		owes  string
		takes takes         // the pieces that the client takes after the end began
		ends  time.Duration // when the call ends by itself, after the end began; 0: never
		minor int           // of the protocol 1.1 or 2.0
		want  string        // what the client owes at last
		at    time.Duration // when it is told to end
	}{
		"nothing is read":                 {owesReading, takes{}, 0, 0, owesReading, second},
		"nothing is read over HTTP/1.1":   {owesReading, takes{}, 0, 1, owesReading, second},
		"a request without an end":        {owesRequest, takes{}, 0, 0, owesRequest, second},
		"it ends in time":                 {owesReading, takes{}, second - 1, 0, "", 0},
		"it reads slowly, to the end":     {owesReading, takes{second * 9 / 10, 5}, second * 5, 0, "", 0},
		"it reads slowly, without an end": {owesReading, takes{second / 20, 1000}, 0, 0, owesSpeed, longest * second},
		"it stops in the middle":          {owesReading, takes{second / 2, 4}, 0, 0, owesReading, 3 * second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := &Proxy{options: Options{patience: second}}
				p.ending, p.end = context.WithCancel(t.Context())
				defer p.end()
				q := &clientEnd{begin: time.Now()}
				w := &taker{ResponseWriter: q}
				r := &http.Request{ProtoMajor: 2 - tc.minor, ProtoMinor: tc.minor}
				r = r.WithContext(context.WithValue(t.Context(), connectionKey{}, &connection{Conn: q}))
				done := p.waitFor(w, r, nil, &report.Exchange{Match: codec.Match{Op: "orgs/get"}}, tc.owes)
				time.Sleep(time.Hour) // as long as the run goes on, a client has all the time that it wants
				if q.read+q.write != 0 || len(q.shut) > 0 || len(p.owing) > 0 {
					t.Fatalf("it is told to end before the run does: %+v, %v", q, p.owing)
				}
				q.begin = time.Now()
				p.end()
				go func() {
					for range tc.takes.times {
						time.Sleep(tc.takes.every)
						_, _ = w.Write([]byte("a piece"))
					}
				}()
				if tc.ends > 0 {
					time.Sleep(tc.ends)
					done()
				} else {
					time.Sleep(time.Minute)
					defer done()
				}
				synctest.Wait()
				p.mu.Lock()
				defer p.mu.Unlock()
				if tc.want == "" {
					if len(p.owing) > 0 || q.read+q.write != 0 || len(q.shut) > 0 {
						t.Errorf("it owes %v, and is told to end: %+v", p.owing, q)
					}
					return
				}
				if len(p.owing) != 1 || !strings.HasSuffix(p.owing[0].Error(), "a client "+tc.want+": orgs/get") {
					t.Errorf("it owes %v", p.owing)
				}
				// Over HTTP/1.1 the end of an answer is that of the connection. Otherwise the connection has as long again.
				told, shut := q.write, []time.Duration{tc.at + second}
				if tc.owes == owesRequest {
					told = q.read
				} else if tc.minor == 1 {
					told, shut = tc.at, []time.Duration{tc.at, tc.at + second}
				}
				if told != tc.at || !slices.Equal(q.shut, shut) {
					t.Errorf("it is told to end after %v and its connection after %v, want %v and %v", told, q.shut, tc.at, shut)
				}
			})
		})
	}
}

// long is for what comes at once on a quiet machine. A busy one can take much longer, and then a test is slow and not wrong.
const long = 3 * time.Minute

// soon waits until something is there.
func soon(t *testing.T, what string, there func() bool) {
	t.Helper()
	for end := time.Now().Add(long); !there(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("after %v there is not %s", long, what)
		}
	}
}

// asking hears of each call that reaches the proxy.
type asking chan struct{}

func (a asking) watch(o *Options) { o.Watch = a }

func (a asking) wait(t *testing.T) {
	t.Helper()
	select {
	case <-a:
	case <-time.After(long):
		t.Fatalf("after %v no call has reached the proxy", long)
	}
}

func (a asking) Asked(*http.Request)         { a <- struct{}{} }
func (asking) Answered(report.Exchange, int) {}

// The end of a run waits for a client that owes something, and not for the emulator that has done its part. When a client has
// to be waited for, it has more time than Close, so a Close that waits for nothing fails.
func TestAClientThatTheEndWaitsFor(t *testing.T) {
	const op = "orgs/list-members"
	ask := func(t *testing.T, c *http.Client, base string, body io.Reader) *http.Response {
		req, err := http.NewRequest(http.MethodGet, base+"/orgs/a/members", body)
		if err != nil {
			t.Error(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := c.Do(req)
		if err != nil {
			t.Error(err)
			return &http.Response{Body: http.NoBody}
		}
		return resp
	}
	// ends closes the run. It wants an error that names the call, or none.
	ends := func(t *testing.T, s *setup, owes string) {
		t.Helper()
		err := s.closeWithin(t, long)
		if owes == "" && err != nil {
			t.Error(err)
		}
		if owes == "" {
			return
		}
		if err == nil || strings.Contains(err.Error(), "emulator") {
			t.Fatal(err)
		}
		// On a busy machine the buffers can still take pieces for the client when the time is over. What is said when is above.
		slow := owes == owesReading && strings.HasSuffix(err.Error(), "a client "+owesSpeed+": "+op)
		if !slow && !strings.HasSuffix(err.Error(), "a client "+owes+": "+op) {
			t.Error(err)
		}
	}
	patient := func(owes string) time.Duration {
		if owes == "" {
			return 2 * long
		}
		return 200 * time.Millisecond
	}
	for way, open := range map[string]func(t *testing.T, its func(*Options)) (*setup, *http.Client, string){
		"at the endpoint": func(t *testing.T, its func(*Options)) (*setup, *http.Client, string) {
			s := start(t, its)
			return s, &http.Client{Transport: &http.Transport{}}, s.URL()
		},
		"over TLS": func(t *testing.T, its func(*Options)) (*setup, *http.Client, string) {
			s, ca := forwarding(t, ModeForward, its)
			return s, client(t, s, ca, false), "https://api.github.com"
		},
		"over HTTP/2": func(t *testing.T, its func(*Options)) (*setup, *http.Client, string) {
			s, ca := forwarding(t, ModeForward, its)
			return s, client(t, s, ca, true), "https://api.github.com"
		},
	} {
		for name, owes := range map[string]string{"an answer that is not read": owesReading, "one that is read late": ""} {
			t.Run(name+", "+way, func(t *testing.T) {
				t.Parallel()
				s, c, base := open(t, func(o *Options) { o.patience = patient(owes) })
				s.stub.does(reply(200, "[]"+strings.Repeat(" ", 20<<20))) // nothing that takes long to look at
				resp := ask(t, c, base, nil)
				defer func() { _ = resp.Body.Close() }()
				_, _ = resp.Body.Read(make([]byte, 10))
				if owes == "" {
					go func() { time.Sleep(50 * time.Millisecond); _, _ = io.Copy(io.Discard, resp.Body) }()
				}
				ends(t, s, owes)
				if all := s.records(t); len(all) != 1 || all[0].Verdict != contract.OK {
					t.Errorf("%+v", all)
				}
			})
		}
		t.Run("a request without an end, "+way, func(t *testing.T) {
			t.Parallel()
			asked := make(asking, 1)
			s, c, base := open(t, func(o *Options) { o.patience, o.Watch = patient(owesRequest), asked })
			body, writer := io.Pipe()
			go func() { _, _ = io.WriteString(writer, "{") }()
			answered := make(chan struct{})
			go func() {
				defer close(answered)
				_ = ask(t, c, base, body).Body.Close()
			}()
			select {
			case <-asked: // the call itself, and not only the CONNECT before it
			case <-answered:
				t.Fatal("the call ends without a word of its client")
			}
			ends(t, s, owesRequest)
			if got := s.judge(t, "bar"); !slices.Equal(got.NotJudged, []string{"request-incomplete, once"}) {
				t.Errorf("got %+v", got)
			}
			_ = writer.Close()
			<-answered
		})
	}
}

// smallBuffer connects with a buffer that does not grow. A system says that there is room again only when much of a buffer is
// free: with one of megabytes the proxy sees nothing for most of a second, although the client reads.
func smallBuffer(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err == nil {
		err = c.(*net.TCPConn).SetReadBuffer(32 << 10)
	}
	return c, err
}

// The proxy sees over each protocol that a client takes the next piece, also while the run ends.
func TestAClientThatReadsSlowly(t *testing.T) {
	const whole, piece = 20 << 20, 2 << 20
	for way, open := range map[string]func(*Options) (*setup, *http.Client, string){
		"HTTP/1.1": func(o *Options) (*setup, *http.Client, string) {
			s := start(t, func(its *Options) { its.patience, its.took = o.patience, o.took })
			return s, &http.Client{Transport: &http.Transport{DialContext: smallBuffer}}, s.URL()
		},
		"HTTP/2": func(o *Options) (*setup, *http.Client, string) {
			s, ca := forwarding(t, ModeForward, func(its *Options) { its.patience, its.took = o.patience, o.took })
			return s, client(t, s, ca, true), "https://api.github.com"
		},
	} {
		t.Run(way, func(t *testing.T) {
			var taken atomic.Int64
			s, c, base := open(&Options{patience: 2 * long, took: func() { taken.Add(1) }})
			s.stub.does(reply(200, "[]"+strings.Repeat(" ", whole)))
			req, err := http.NewRequest(http.MethodGet, base+"/orgs/a/members", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			ended := make(chan error, 1)
			go func() { ended <- s.closeWithin(t, long) }()
			<-s.ending.Done()
			seen := taken.Load()
			for all := int64(0); all < whole/2; {
				n, err := io.CopyN(io.Discard, resp.Body, piece)
				if all += n; err != nil {
					t.Fatal(err)
				}
				for end := time.Now().Add(long); taken.Load() == seen; time.Sleep(time.Millisecond) {
					if time.Now().After(end) {
						t.Fatalf("the client has %d bytes, and the proxy sees none of the last ones", all)
					}
				}
				seen = taken.Load()
			}
			select {
			case err := <-ended:
				t.Fatalf("the run ends while the client reads: %v", err)
			default:
			}
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				t.Error(err)
			}
			if err := <-ended; err != nil {
				t.Error(err)
			}
		})
	}
}

// frameOf writes a frame of HTTP/2.
func frameOf(kind, flags byte, stream uint32, data string) string {
	head := binary.BigEndian.AppendUint32(nil, uint32(len(data))<<8|uint32(kind)) //nolint:gosec // a short one
	return string(binary.BigEndian.AppendUint32(append(head, flags), stream)) + data
}

// askForMembers is a whole request in one frame.
func askForMembers(stream uint32, host string) string {
	text := func(s string) string { return string(rune(len(s))) + s }
	return frameOf(headersFrame, 5, stream, "\x82\x87\x04"+text("/orgs/a/members")+"\x01"+text(host)+"\x0f\x08"+text("Bearer "+token)) // GET and https
}

func (s *setup) closeWithin(t *testing.T, limit time.Duration) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	return s.Close(ctx)
}

// A client over HTTP/2 can allow a large answer and then read nothing of its connection. A deadline of its call does not help
// then, because the word that the call is over cannot be sent either.
func TestAClientThatLeavesItsConnectionAlone(t *testing.T) {
	const host = "api.github.com"
	s, _ := forwarding(t, ModeForward, func(o *Options) { o.patience = 200 * time.Millisecond })
	s.stub.does(reply(200, "[]"+strings.Repeat(" ", 20<<20)))
	roots := x509.NewCertPool()
	roots.AddCert(s.authority.cert)
	c := tls.Client(tunnelTo(t, s, host), &tls.Config{RootCAs: roots, ServerName: host, NextProtos: []string{"h2"}})
	defer func() { _ = c.Close() }()
	const window = "\x7f\xff\x00\x00"
	if _, err := io.WriteString(c, preface+frameOf(4, 0, 0, "\x00\x04"+window)+frameOf(8, 0, 0, window)+askForMembers(1, host)); err != nil {
		t.Fatal(err)
	}
	soon(t, "a record", func() bool { return len(s.records(t)) > 0 })
	if err := s.closeWithin(t, long); err == nil || !strings.HasSuffix(err.Error(), "orgs/list-members") || strings.Contains(err.Error(), "emulator") {
		t.Error(err)
	}
}

// expiring is a connection whose deadline is over before somebody reads. Then it has what it is given.
type expiring struct {
	net.Conn
	deadlines int
	reads     []string // each after a deadline of its own; an empty one means that nothing came
}

func (e *expiring) SetReadDeadline(time.Time) error { e.deadlines++; return nil }

func (e *expiring) Read(b []byte) (int, error) {
	if e.deadlines == 0 || e.deadlines > len(e.reads) || e.reads[e.deadlines-1] == "" {
		return 0, &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}
	}
	return copy(b, e.reads[e.deadlines-1]), nil
}

func TestADeadlineThatABusyServerMisses(t *testing.T) {
	for name, tc := range map[string]struct {
		running int64
		reads   []string
		want    string
		looks   int
	}{
		"something is there":        {0, []string{"a request"}, "a request", 1},
		"nothing is":                {0, []string{"", "a request"}, "", 1},
		"a call is still under way": {1, []string{"", "", "a request"}, "a request", 3},
	} {
		conn := &expiring{reads: tc.reads}
		c := &connection{Conn: conn}
		c.running.Store(tc.running)
		b := make([]byte, 20)
		n, err := c.readOn(conn.Read, b)
		if string(b[:n]) != tc.want || (err == nil) != (n > 0) || conn.deadlines != tc.looks {
			t.Errorf("%s: %q after %d looks, %v", name, b[:n], conn.deadlines, err)
		}
	}
}

// outlives has a call under way when the deadline of its connection is over.
func (s *setup) outlives(t *testing.T, c *http.Client, base string) {
	t.Helper()
	asked, hold := make(chan bool, 1), make(chan bool)
	s.stub.does(func(w http.ResponseWriter, r *http.Request) { asked <- true; <-hold; members(w, r) })
	go func() {
		<-asked
		s.ledger.mu.Lock()
		for c := range s.ledger.open {
			_ = c.SetReadDeadline(time.Now())
		}
		s.ledger.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		close(hold)
	}()
	if status, _, err := get(t, c, base+"/orgs/a/members"); status != http.StatusOK {
		t.Errorf("%s: got %d, %v", base, status, err)
	}
	if err := s.closeWithin(t, long); err != nil {
		t.Error(err)
	}
}

func TestACallThatOutlivesTheDeadlineOfItsConnection(t *testing.T) {
	s, ca := forwarding(t, ModeForward)
	s.outlives(t, client(t, s, ca, true), "https://api.github.com")
}
