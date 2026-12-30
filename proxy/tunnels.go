package proxy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// tunnel is a connection that a client opened to a host through the proxy.
type tunnel struct {
	net.Conn
	buffered *bufio.Reader // what the client sent before it had its answer
	host     string
}

func (t *tunnel) Read(b []byte) (int, error) { return t.buffered.Read(b) }

// secured is what a client says inside the TLS of a tunnel. The server gets it as a connection without TLS,
// so that the requests can be counted before the server sees them: over HTTP/2 it refuses some by itself, and
// tells nobody.
type secured struct {
	net.Conn // a tls.Conn. It is not embedded as one: Go 1.26 speaks no HTTP/2 on a connection that tells of its TLS
	c        *connection
	frames   frames
	said     frames // by the server
}

func newSecured(c *connection) *secured {
	return &secured{Conn: c.tls, c: c, frames: frames{over: c.heard}, said: frames{started: true, over: c.told}}
}

func (s *secured) Write(b []byte) (int, error) {
	if s.c.http2.Load() {
		s.said.read(b)
	}
	return s.Conn.Write(b)
}

func (s *secured) Read(b []byte) (int, error) {
	read := s.Conn.Read
	if s.frames.started { // over HTTP/1.1 a handler reads for itself
		read = func(b []byte) (int, error) { return s.c.readOn(s.Conn.Read, b) }
	}
	n, err := read(b)
	if err != nil && !s.c.tls.ConnectionState().HandshakeComplete && !isEnd(err) {
		s.c.refused.Store(true)
	}
	s.c.opened.Add(s.frames.read(b[:n]))
	if s.frames.started {
		s.c.http2.Store(true)
	}
	s.c.half.Store(s.frames.begun)
	return n, err
}

// isEnd tells of a connection that just ended. A client that gives up a call while TLS is set up leaves like
// that; one that refuses the certificate says so, and one that speaks no TLS is no end either.
func isEnd(err error) bool {
	return slices.ContainsFunc([]error{io.EOF, io.ErrUnexpectedEOF, net.ErrClosed, os.ErrDeadlineExceeded, syscall.ECONNRESET, syscall.EPIPE}, func(end error) bool { return errors.Is(err, end) })
}

// frames follows the frames of HTTP/2, in whatever pieces they come.
type frames struct {
	started bool   // the client has said that it speaks HTTP/2
	other   bool   // it speaks something else
	head    []byte // what there is of the next frame's head
	skip    int    // what is left of the last frame
	last    uint32 // the last stream that was opened
	begun   bool   // the frame that opens it is not whole yet

	over   func(kind byte, stream uint32, start []byte) // called for each frame that is whole; can be nil
	kind   byte                                         // of the last frame
	stream uint32                                       // the same
	start  []byte                                       // what it begins with, up to startOfFrame
}

const (
	preface   = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	frameHead = 9 // three bytes of length, the type, the flags, and four of the stream

	headersFrame = 1
	resetFrame   = 3
	goAwayFrame  = 7

	startOfFrame = 8 // a GOAWAY has its reason there, behind the last stream
)

// read gives how many streams, and so requests, these bytes open: each begins with a HEADERS frame of a stream
// above all before it. One that is not whole opens nothing. The end of a connection can cut it off, when a client takes its
// call back and leaves.
func (f *frames) read(b []byte) (opened int64) {
	for len(b) > 0 && !f.other {
		if f.skip > 0 {
			n := min(f.skip, len(b))
			f.start = append(f.start, b[:min(n, startOfFrame-len(f.start))]...)
			f.skip, b = f.skip-n, b[n:]
			opened += f.whole()
			continue
		}
		want := frameHead
		if !f.started {
			want = len(preface)
		}
		n := min(want-len(f.head), len(b))
		f.head, b = append(f.head, b[:n]...), b[n:]
		if !f.started && !strings.HasPrefix(preface, string(f.head)) {
			f.other = true
		}
		if len(f.head) < want {
			continue
		}
		if f.started {
			f.skip = int(f.head[0])<<16 | int(f.head[1])<<8 | int(f.head[2])
			stream := binary.BigEndian.Uint32(f.head[5:]) & (1<<31 - 1)
			if f.head[3] == headersFrame && stream > f.last {
				f.last, f.begun = stream, true
			}
			f.kind, f.stream, f.start = f.head[3], stream, f.start[:0]
			opened += f.whole()
		}
		f.started, f.head = true, f.head[:0]
	}
	return opened
}

// whole gives 1 when the frame that opens a stream has come to its end.
func (f *frames) whole() int64 {
	if f.skip > 0 {
		return 0
	}
	if f.over != nil {
		f.over(f.kind, f.stream, f.start)
	}
	if !f.begun {
		return 0
	}
	f.begun = false
	return 1
}

// tunnels hands the connections to the server inside them.
type tunnels struct {
	conns  chan net.Conn
	once   sync.Once
	closed chan struct{}
	addr   net.Addr
}

func (t *tunnels) add(c net.Conn) {
	select {
	case t.conns <- c:
	case <-t.closed:
		_ = c.Close()
	}
}

func (t *tunnels) Accept() (net.Conn, error) {
	select {
	case c := <-t.conns:
		return c, nil
	case <-t.closed:
		return nil, net.ErrClosed
	}
}

func (t *tunnels) Close() error {
	t.once.Do(func() { close(t.closed) })
	return nil
}

func (t *tunnels) Addr() net.Addr { return t.addr }
