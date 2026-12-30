package proxy

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// quiet drops what net/http logs: it can hold a part of a request.
var quiet = log.New(io.Discard, "", 0)

// ledger has every connection that a client opened, on every listener, until it is settled. net/http
// answers some calls by itself, or not at all, and no handler sees them: a request line that it cannot
// read, or the start of TLS on a port that speaks HTTP. A connection that brought something which became
// no request is lost, and somebody has to hear of it before the run is judged.
type ledger struct {
	mu      sync.Mutex
	open    map[*connection]bool
	arrival map[string]chan struct{} // by the address of a connection that is waited for

	running atomic.Int64 // the handlers that are at work
}

func newLedger() *ledger {
	return &ledger{open: map[*connection]bool{}, arrival: map[string]chan struct{}{}}
}

// connection is one that is in the ledger.
type connection struct {
	net.Conn
	over   func(*connection) // called once, when it is settled
	read   atomic.Bool       // it brought something since its last request ended
	served atomic.Bool       // and that became a request
	ever   atomic.Bool       // one of its requests reached a handler
	active atomic.Bool       // net/http has read the start of a request
	tls    *tls.Conn         // what is spoken on it; nil for one without TLS

	refused atomic.Bool // the client did not take the TLS, or spoke none
	secure  atomic.Bool // of the endpoint: the client began to speak TLS
	shaken  atomic.Bool // and it was set up
	http2   atomic.Bool // the client speaks HTTP/2
	half    atomic.Bool // and has sent a part of a request's head
	hungUp  atomic.Bool // the server ends the connection over HTTP/2 because of what the client sent
	back    sync.Map    // the streams that the client took back

	opened, handled atomic.Int64 // the requests that came over HTTP/2, and those of all that reached a handler

	closed time.Time // of the ledger, which has the lock: when it ended while a request that came was still on its way to a handler

	running atomic.Int64 // the handlers that are at work on it. net/http can call it idle before one begins
}

func (c *connection) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.read.Store(true)
	}
	return n, err
}

// Write sees the answers that net/http gives by itself. What they answer can have come together with the
// request before.
func (c *connection) Write(b []byte) (int, error) {
	if !c.served.Load() {
		c.read.Store(true)
	}
	return c.Conn.Write(b)
}

// heard and told follow the frames of HTTP/2 from the client and to it. Who ended a call is said nowhere else.
func (c *connection) heard(kind byte, stream uint32, _ []byte) {
	if kind == resetFrame {
		c.back.Store(stream, true)
	}
}

func (c *connection) told(kind byte, _ uint32, start []byte) {
	if kind == goAwayFrame && len(start) == startOfFrame && binary.BigEndian.Uint32(start[4:]) != 0 { // 0 is an ordinary end
		c.hungUp.Store(true)
	}
}

func (l *ledger) add(conn net.Conn, over func(*connection)) *connection {
	c := &connection{Conn: conn, over: over}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open[c] = true
	return c
}

// settle takes a connection out of the ledger. The caller has the lock, also while the loss is reported:
// who gets the lock afterwards knows that the report is written.
func (l *ledger) settle(c *connection) {
	if !l.open[c] {
		return
	}
	delete(l.open, c)
	c.over(c)
}

// listener puts what it accepts into the ledger. lost is called for a connection that brought something
// which became no request.
type listener struct {
	net.Listener
	ledger *ledger
	lost   func()
}

func (l listener) Accept() (net.Conn, error) {
	c, err := l.accept(func(c *connection) {
		if c.read.Load() && !c.served.Load() {
			l.lost()
		}
	})
	if err != nil {
		return nil, err // and no connection that is nil and does not look so
	}
	return c, nil
}

// accept puts the next connection into the ledger. over is called when it is settled.
func (l listener) accept(over func(*connection)) (*connection, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	c := l.ledger.add(conn, over)
	l.ledger.mu.Lock()
	defer l.ledger.mu.Unlock()
	if waiting := l.ledger.arrival[conn.RemoteAddr().String()]; waiting != nil {
		close(waiting)
		delete(l.ledger.arrival, conn.RemoteAddr().String())
	}
	return c, nil
}

type connectionKey struct{}

// server serves connections of the ledger. Every request reaches the handler, also OPTIONS *.
func (l *ledger) server(handler http.HandlerFunc) *http.Server {
	return &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			l.running.Add(1) // also beyond the end of its connection, over HTTP/2
			defer l.running.Add(-1)
			if c, _ := r.Context().Value(connectionKey{}).(*connection); c != nil {
				c.running.Add(1)
				defer c.running.Add(-1)
			}
			l.requested(r.Context())
			handler(w, r)
		}),
		DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout:            30 * time.Second,
		ErrorLog:                     quiet,
		// A call goes on when its client gave up, and keeps its place. With a limit the next ones would wait for one, and Go
		// forgets those whose client gives up while they wait. They cost no more than as many connections over HTTP/1.1.
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: math.MaxInt32},
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, connectionKey{}, known(conn))
		},
		ConnState: l.state,
	}
}

// known gives the ledger's connection of the one that a server has.
func known(conn net.Conn) *connection {
	switch conn := conn.(type) {
	case *secured:
		return conn.c
	case *incoming:
		return conn.c
	case *connection:
		return conn
	}
	return nil
}

func (l *ledger) requested(ctx context.Context) {
	c, _ := ctx.Value(connectionKey{}).(*connection)
	if c == nil {
		return
	}
	c.served.Store(true)
	c.ever.Store(true)
	l.mu.Lock()
	defer l.mu.Unlock()
	if c.handled.Add(1) >= c.opened.Load() && !c.closed.IsZero() {
		l.settle(c)
	}
}

// handOver puts a connection, on which TLS is to be spoken, in the place of the one that the request of a
// context came over. A handler has taken that from its server, and until this call it is in no hands but the
// handler's.
func (l *ledger) handOver(ctx context.Context, conn net.Conn, config *tls.Config, over func(*connection)) *connection {
	c := &connection{Conn: conn, over: over}
	c.tls = tls.Server(c, config)
	before, _ := ctx.Value(connectionKey{}).(*connection)
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.open, before)
	l.open[c] = true
	return c
}

// state hears of a connection from net/http, which calls it active when it has
// read the start of a request, and idle after the answer.
func (l *ledger) state(conn net.Conn, state http.ConnState) {
	c := known(conn)
	if c == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	switch state {
	case http.StateActive:
		c.active.Store(true)
	case http.StateIdle:
		c.active.Store(false)
		c.read.Store(false)
		c.served.Store(false)
	case http.StateHijacked: // it stays, as one that is being answered, until handOver has the next in its place
	case http.StateClosed:
		if c.opened.Load() > c.handled.Load() {
			c.closed = time.Now()
			return
		}
		l.settle(c)
	}
}

const (
	closingRead = 100 * time.Millisecond // for what a client has sent and nobody has read yet
	closingWait = 2 * time.Second

	closingStart = 500 * time.Millisecond // for a handler that net/http has started, and that has not run yet
)

// drain waits until everything that clients sent before the call was read. A connection can wait in the
// queue of the system, where nobody but the system knows of it, and behind an answer that is under way there
// can be the next request already. The context limits how long an answer may take. A handler that is still at
// work then is an error: what it answers comes too late for the reports.
func (l *ledger) drain(ctx context.Context, listeners []net.Listener) error {
	var err error
	for _, inner := range listeners {
		err = errors.Join(err, l.acceptAll(inner.Addr()))
	}
	for end := time.Now().Add(closingWait); ctx.Err() == nil; time.Sleep(closingRead / 10) {
		l.mu.Lock()
		answering, waiting := l.running.Load(), 0
		for c := range l.open {
			switch {
			case !c.closed.IsZero():
				if time.Since(c.closed) < closingStart {
					waiting++
				}
			case c.running.Load() > 0: // it reads for itself
			default:
				waiting++
				_ = c.SetReadDeadline(time.Now().Add(closingRead)) // one that is closed already has none
			}
		}
		l.mu.Unlock()
		if answering > 0 {
			end = time.Now().Add(closingWait) // what comes after it has its own time
		} else if waiting == 0 || time.Now().After(end) {
			break
		}
		time.Sleep(closingRead)
	}
	if n := l.running.Load(); n > 0 && ctx.Err() != nil {
		err = errors.Join(err, fmt.Errorf("the run ends before the emulator has answered every call, and %d still wait: %w", n, ctx.Err()))
	}
	return err
}

// acceptAll returns when a listener has accepted every connection that was there before the call: the
// queue is in order, so it is when one of our own has come through.
func (l *ledger) acceptAll(address net.Addr) error {
	l.mu.Lock()
	conn, err := net.DialTimeout(address.Network(), address.String(), closingWait)
	if err != nil {
		l.mu.Unlock()
		return err
	}
	defer func() { _ = conn.Close() }()
	arrived := make(chan struct{})
	l.arrival[conn.LocalAddr().String()] = arrived
	l.mu.Unlock()
	select {
	case <-arrived:
		return nil
	case <-time.After(closingWait):
		return errors.New("the proxy does not accept connections any more")
	}
}

// close settles every connection that is left. Afterwards nothing is reported.
func (l *ledger) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for c := range l.open {
		l.settle(c)
	}
}
