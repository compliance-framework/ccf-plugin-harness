package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/hostmap"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// patience is how long the end of a run waits for a client that still owes something to its call. One that is at work needs
// milliseconds for that, and what it waits for from the emulator has a time of its own. For one that reads its answer it
// counts from the last piece that the client took, and longest times that is the most for all of it.
const (
	patience = 5 * time.Second
	longest  = 6
)

// What a client can owe.
const (
	owesRequest = "has not ended its request. End it, or cancel the call"
	owesReading = "does not read its answer to the end. Read it and close the body, or cancel the call"
	owesSpeed   = "still reads its answer, too slowly to wait for the end of it. Read all of it before the run ends, or cancel the call"
)

// taker is the client's end of an answer. It knows when the client took the last piece.
type taker struct {
	http.ResponseWriter
	last atomic.Int64 // in nanoseconds since 1970
	took func()       // of Options
}

func (t *taker) Write(b []byte) (all int, err error) {
	for len(b) > 0 && err == nil {
		var n int
		n, err = t.ResponseWriter.Write(b[:min(len(b), 4<<10)])
		if b, all = b[n:], all+n; n > 0 {
			if t.last.Store(time.Now().UnixNano()); t.took != nil {
				t.took()
			}
		}
	}
	return all, err
}

// Unwrap is for http.ResponseController.
func (t *taker) Unwrap() http.ResponseWriter { return t.ResponseWriter }

// waitFor begins a time in which a call waits for its client; done ends it. When the run ends in between, the client has a
// moment left. Then its call is stopped, and Close has an error that names it.
func (p *Proxy) waitFor(w http.ResponseWriter, r *http.Request, route *hostmap.Route, e *report.Exchange, owes string) (done func()) {
	waiting, over := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	patient := func(until time.Time) bool {
		select {
		case <-waiting.Done():
			return false
		case <-time.After(time.Until(until)):
			return true
		}
	}
	reader, _ := w.(*taker)
	// exhausted waits, and says what the client owes then. It is empty when the call has ended.
	exhausted := func() string {
		since := time.Now()
		for end := since.Add(longest * p.options.patience); ; {
			until := since.Add(p.options.patience)
			if until.After(end) {
				until = end
			}
			if !patient(until) {
				return ""
			}
			if reader != nil && time.Unix(0, reader.last.Load()).After(since) {
				since = time.Unix(0, reader.last.Load())
			}
			switch now := time.Now(); {
			case !now.Before(since.Add(p.options.patience)):
				return owes
			case !now.Before(end):
				return owesSpeed
			}
		}
	}
	stop := context.AfterFunc(p.ending, func() {
		defer close(stopped)
		says := exhausted()
		if says == "" {
			return
		}
		p.owed(route, e, says)
		c, _ := r.Context().Value(connectionKey{}).(*connection)
		switch its := http.NewResponseController(w); { // the server's connections have deadlines
		case owes == owesRequest:
			_ = its.SetReadDeadline(time.Now())
		case r.ProtoMajor == 1 && c != nil: // the end of its answer is that of the connection. TLS would try to say goodbye first
			_ = c.Close()
		default:
			_ = its.SetWriteDeadline(time.Now())
		}
		if patient(time.Now().Add(p.options.patience)) && c != nil {
			_ = c.Close() // over HTTP/2 it can leave the whole connection alone
		}
	})
	return func() {
		over()
		if !stop() {
			<-stopped // it has w in its hands, which is worth nothing after the call
		}
	}
}

// owed keeps what a client owed when the run ended. No value of the request is in it.
func (p *Proxy) owed(route *hostmap.Route, e *report.Exchange, owes string) {
	op := e.Match.Op
	if op == "" && route != nil {
		op = route.Codec.Identify(e.Request).Op // which can need the whole request
	}
	if op == "" {
		op = "a call without a known operation"
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.owing = append(p.owing, fmt.Errorf("the run ends, and it is not judged, because a client %s: %s", owes, op))
}

// readOn reads what a client says over HTTP/2. At the end of a run the deadline of a connection means that nothing more is
// there, and a busy server can come too late for it: what the client has sent by then would be lost without a word. So a
// connection whose time is over is looked at once more, and for as long as one of its calls is under way.
func (c *connection) readOn(read func(b []byte) (int, error), b []byte) (int, error) {
	for late := false; ; late = true {
		n, err := read(b)
		if n > 0 || !errors.Is(err, os.ErrDeadlineExceeded) || late && c.running.Load() == 0 {
			return n, err
		}
		if err := c.SetReadDeadline(time.Now().Add(closingRead)); err != nil {
			return 0, err
		}
	}
}
