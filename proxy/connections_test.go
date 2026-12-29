package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// counted is a server of a ledger that counts its requests and what was lost.
type counted struct {
	ledger         *ledger
	listener       net.Listener
	server         *http.Server
	requests, lost atomic.Int32
}

func newCounted(t *testing.T) *counted {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &counted{ledger: newLedger(), listener: inner}
	c.server = c.ledger.server(func(w http.ResponseWriter, r *http.Request) {
		c.requests.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "ok")
	})
	go func() { _ = c.server.Serve(listener{inner, c.ledger, func() { c.lost.Add(1) }}) }()
	return c
}

func (c *counted) close(t *testing.T) {
	t.Helper()
	if err := c.ledger.drain(t.Context(), []net.Listener{c.listener}); err != nil {
		t.Error(err)
	}
	if err := c.server.Shutdown(t.Context()); err != nil {
		t.Error(err)
	}
	c.ledger.close()
}

const good, bad = "GET /a HTTP/1.1\r\nHost: x\r\n\r\n", "GET /100%/a HTTP/1.1\r\nHost: x\r\n\r\n"

func TestLedger(t *testing.T) {
	for name, tc := range map[string]struct {
		parts    []string // the answer is read after each but the last
		requests int32
		lost     int32
	}{
		"nothing":                          {nil, 0, 0},
		"a request":                        {[]string{good}, 1, 0},
		"two requests":                     {[]string{good, good}, 2, 0},
		"one with a body":                  {[]string{"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"}, 1, 0},
		"a path that is not escaped":       {[]string{bad}, 0, 1},
		"the same after a good one":        {[]string{good, bad}, 1, 1},
		"the same together with a good":    {[]string{good + bad}, 1, 1},
		"OPTIONS *":                        {[]string{"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n"}, 1, 0},
		"the start of TLS":                 {[]string{"\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03"}, 0, 1},
		"HTTP/2 without a word":            {[]string{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"}, 1, 0},
		"a part of a request":              {[]string{"GET /a HT"}, 0, 1},
		"a part of one after a good one":   {[]string{good, "GET /a HT"}, 1, 1},
		"an expectation that nobody knows": {[]string{"POST /a HTTP/1.1\r\nHost: x\r\nExpect: tea\r\nContent-Length: 1\r\n\r\n"}, 0, 1},
	} {
		for _, stays := range []bool{false, true} { // whether the client holds the connection until the end
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				c := newCounted(t)
				conn, err := net.Dial("tcp", c.listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				answers := bufio.NewReader(conn)
				for i, part := range tc.parts {
					if _, err := io.WriteString(conn, part); err != nil {
						t.Fatal(err)
					}
					if i < len(tc.parts)-1 {
						resp, err := http.ReadResponse(answers, nil)
						if err != nil {
							t.Fatal(err)
						}
						_, _ = io.Copy(io.Discard, resp.Body)
						_ = resp.Body.Close()
					}
				}
				if !stays {
					_ = conn.Close()
				} else {
					defer func() { _ = conn.Close() }()
				}
				start := time.Now()
				c.close(t)
				if got := c.requests.Load(); got != tc.requests || c.lost.Load() != tc.lost {
					t.Errorf("%d requests and %d lost, want %d and %d", got, c.lost.Load(), tc.requests, tc.lost)
				}
				if took := time.Since(start); took > closingWait+time.Second {
					t.Errorf("the end took %v", took)
				}
			})
		}
	}
}

// What is still open at the very end is settled too, and once.
func TestLedgerSettlesOnce(t *testing.T) {
	l, over := newLedger(), 0
	here, there := net.Pipe()
	defer func() { _, _ = here.Close(), there.Close() }()
	c := l.add(here, func(c *connection) { over++ })
	l.close()
	if over != 1 {
		t.Error("a connection is left at the end")
	}
	l.state(c, http.StateClosed) // net/http is late
	l.close()
	if over != 1 {
		t.Errorf("the connection was settled %d times", over)
	}
}

// Many clients that say hello and go, right before the end.
func TestLedgerAtTheEnd(t *testing.T) {
	for i := range 40 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			c := newCounted(t)
			const clients = 5
			for i := range clients {
				conn, err := net.Dial("tcp", c.listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(conn, strings.Repeat("\x16", i+1)); err != nil {
					t.Fatal(err)
				}
				_ = conn.Close()
			}
			c.close(t)
			if got := c.lost.Load(); got != clients {
				t.Errorf("%d of %d connections are lost without a word", clients-got, clients)
			}
		})
	}
}

// A client has its answer before the server knows that it is through with it. What it sends then is no less a
// request for that, and the end of the run waits for it.
func TestLedgerWaitsForAnAnswerUnderWay(t *testing.T) {
	for name, tc := range map[string]struct {
		next           string
		requests, lost int32
	}{"a request": {good, 2, 0}, "a part of one": {"GET /a HT", 1, 1}, "one that nobody can read": {bad, 1, 1}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, through := newCounted(t), make(chan struct{})
			c.server.Handler = after(c.server.Handler, through)
			conn, err := net.Dial("tcp", c.listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if _, err := io.WriteString(conn, good); err != nil {
				t.Fatal(err)
			}
			if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil { //nolint:bodyclose // the connection goes on
				t.Fatal(err)
			}
			if _, err := io.WriteString(conn, tc.next); err != nil {
				t.Fatal(err)
			}
			ended := make(chan struct{})
			go func() { defer close(ended); c.close(t) }()
			select {
			case <-ended:
				t.Error("the run ends before the answer")
			case <-time.After(5 * closingRead):
			}
			close(through)
			<-ended
			if got := c.requests.Load(); got != tc.requests || c.lost.Load() != tc.lost {
				t.Errorf("%d requests and %d lost, want %d and %d", got, c.lost.Load(), tc.requests, tc.lost)
			}
		})
	}
}

// after sends each answer, and ends only when it may.
func after(h http.Handler, through chan struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2")
		h.ServeHTTP(w, r)
		_ = http.NewResponseController(w).Flush()
		<-through
	})
}

// Between two servers a connection is only in the hands of a handler, and a run that ends then waits for it.
func TestLedgerWaitsForAConnectionOnItsWay(t *testing.T) {
	l := newLedger()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	taken, over := make(chan func(), 1), atomic.Int32{}
	server := l.server(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		through := make(chan struct{})
		taken <- func() { close(through) }
		<-through
		l.state(l.handOver(r.Context(), conn, &tls.Config{}, func(*connection) { over.Add(1) }), http.StateClosed)
		_ = conn.Close()
	})
	go func() { _ = server.Serve(listener{inner, l, func() { t.Error("the first connection is lost") }}) }()
	defer func() { _ = server.Close() }()
	conn, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, good); err != nil {
		t.Fatal(err)
	}
	handOver := <-taken
	ended := make(chan error, 1)
	go func() { ended <- l.drain(t.Context(), []net.Listener{inner}); l.close() }()
	select {
	case err := <-ended:
		t.Fatalf("the run ends without the connection: %v", err)
	case <-time.After(5 * closingRead):
	}
	handOver()
	if err := <-ended; err != nil {
		t.Error(err)
	}
	for deadline := time.Now().Add(5 * time.Second); over.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if over.Load() != 1 {
		t.Errorf("the connection was settled %d times", over.Load())
	}
}

// net/http starts a handler and says that the connection has ended, in whatever order the two are heard of.
func TestLedgerHearsOfALateHandler(t *testing.T) {
	for name, comes := range map[string]bool{"a handler that comes late": true, "one that never comes": false} {
		l, lost := newLedger(), -1
		here, there := net.Pipe()
		defer func() { _, _ = here.Close(), there.Close() }()
		c := l.add(here, func(c *connection) { lost = int(c.opened.Load() - c.handled.Load()) })
		c.opened.Store(1)
		l.state(c, http.StateClosed)
		if lost != -1 {
			t.Errorf("%s: the connection is settled before its request", name)
		}
		want := 1
		if comes {
			l.requested(context.WithValue(t.Context(), connectionKey{}, c))
			if want = 0; lost != 0 {
				t.Errorf("%s: it is not settled with its handler", name)
			}
		}
		start := time.Now()
		if err := l.drain(t.Context(), nil); err != nil {
			t.Error(err)
		}
		if l.close(); lost != want || time.Since(start) > closingWait {
			t.Errorf("%s: %d requests are lost after %v, want %d", name, lost, time.Since(start), want)
		}
	}
}

// Over HTTP/2 a client can take a request back before its handler begins. The server calls the connection idle
// then, the handler runs all the same, and nothing else is heard of it. The end does not wait for it for ever.
func TestLedgerForgetsAHandlerThatIsThrough(t *testing.T) {
	c := newCounted(t)
	conn, err := net.Dial("tcp", c.listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, good); err != nil {
		t.Fatal(err)
	}
	if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil { //nolint:bodyclose // the connection goes on
		t.Fatal(err)
	}
	time.Sleep(closingRead)
	c.ledger.mu.Lock()
	for one := range c.ledger.open {
		one.served.Store(true) // as the late handler leaves it
	}
	c.ledger.mu.Unlock()
	start := time.Now()
	c.close(t)
	if took := time.Since(start); took > closingWait+time.Second || c.lost.Load() != 0 {
		t.Errorf("the end takes %v, and %d are lost", took, c.lost.Load())
	}
}

// A call that is not answered in time does not leave without a word.
func TestLedgerTellsOfAnAnswerThatComesTooLate(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, began, through := newLedger(), make(chan struct{}), make(chan struct{})
	server := l.server(func(http.ResponseWriter, *http.Request) { close(began); <-through })
	go func() { _ = server.Serve(listener{inner, l, func() {}}) }()
	conn, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, good); err != nil {
		t.Fatal(err)
	}
	<-began
	ctx, cancel := context.WithTimeout(t.Context(), 3*closingRead)
	defer cancel()
	if err := l.drain(ctx, []net.Listener{inner}); err == nil || !strings.Contains(err.Error(), "and 1 still wait") {
		t.Errorf("got %v", err)
	}
	close(through)
	if err := l.drain(t.Context(), nil); err != nil {
		t.Errorf("after the answer: %v", err)
	}
	_ = server.Close()
}
