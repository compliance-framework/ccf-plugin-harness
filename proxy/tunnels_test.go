package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A request over HTTP/2 that the server refuses is counted, and has no handler.
func TestRequestsInsideATunnel(t *testing.T) {
	a, err := newAuthority([]string{"api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(a.cert)
	config := &tls.Config{NextProtos: []string{"h2", "http/1.1"}, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return a.leaf("api.example.com") }}
	for _, tc := range []struct {
		http2           bool
		te              string
		opened, handled int64
	}{{false, "trailers", 0, 2}, {true, "trailers", 2, 2}, {true, "gzip", 2, 1}} {
		l, over := newLedger(), make(chan *connection, 1)
		all := &tunnels{conns: make(chan net.Conn), closed: make(chan struct{})}
		server := l.server(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
		server.Protocols = new(http.Protocols)
		server.Protocols.SetHTTP1(true)
		server.Protocols.SetUnencryptedHTTP2(true)
		go func() { _ = server.Serve(all) }()
		here, there := net.Pipe()
		c := l.handOver(t.Context(), &tunnel{Conn: there, buffered: bufio.NewReader(there), host: "api.example.com"}, config, func(c *connection) { over <- c })
		all.add(&secured{Conn: c.tls, c: c})
		tr := &http.Transport{ForceAttemptHTTP2: tc.http2, TLSClientConfig: &tls.Config{RootCAs: roots}, Dial: func(string, string) (net.Conn, error) { return here, nil }} //nolint:staticcheck // there is one connection
		for _, te := range []string{"trailers", tc.te} {
			req, err := http.NewRequest(http.MethodGet, "https://api.example.com/a", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Te", te)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		tr.CloseIdleConnections()
		if err := l.drain(t.Context(), nil); err != nil {
			t.Error(err)
		}
		_ = server.Close()
		l.close()
		select {
		case c = <-over:
		case <-time.After(long):
			t.Fatal("the connection is never settled")
		}
		if c.opened.Load() != tc.opened || c.handled.Load() != tc.handled {
			t.Errorf("%+v: %d requests came over HTTP/2, and %d reached the handler", tc, c.opened.Load(), c.handled.Load())
		}
	}
}

// A connection that says it has TLS gets HTTP/1.1 only from the server of Go 1.26.
func TestSecuredSaysNothingOfTLS(t *testing.T) {
	var c net.Conn = &secured{}
	if _, ok := c.(interface{ ConnectionState() tls.ConnectionState }); ok {
		t.Error("the server would take the connection for one with TLS")
	}
}

func TestIsEnd(t *testing.T) {
	for err, want := range map[error]bool{
		io.EOF: true, &net.OpError{Op: "read", Err: syscall.ECONNRESET}: true, &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}: true,
		&net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}: false, &tls.RecordHeaderError{Msg: "no TLS"}: false, errors.New("tls: no cipher suite"): false,
	} {
		if got := isEnd(err); got != want {
			t.Errorf("%v: %v", err, got)
		}
	}
}

func TestFrames(t *testing.T) {
	frame := func(kind byte, stream uint32, length int) string {
		head := []byte{byte(length >> 16), byte(length >> 8), byte(length), kind, 0}
		return string(binary.BigEndian.AppendUint32(head, stream)) + strings.Repeat("\x01", length)
	}
	for name, tc := range map[string]struct {
		text   string
		opened int64
	}{
		"no word":                 {preface + frame(4, 0, 18), 0},
		"two requests":            {preface + frame(headersFrame, 1, 300) + frame(0, 1, 70000) + frame(headersFrame, 3, 1), 2},
		"what ends a body":        {preface + frame(headersFrame, 1, 5) + frame(0, 1, 5) + frame(headersFrame, 1, 5), 1},
		"a reserved bit":          {preface + frame(headersFrame, 1<<31|1, 5) + frame(headersFrame, 1, 5), 1},
		"HTTP/1.1":                {good + strings.Repeat("\x00\x00\x00\x01\x00\x00\x00\x00\x01", 3), 0},
		"a frame without its end": {preface + frame(headersFrame, 1, 5) + frame(headersFrame, 3, 5)[:12], 1},
		"one without a length":    {preface + frame(headersFrame, 1, 0) + frame(4, 0, 0), 1},
		"half a frame at the end": {preface + frame(headersFrame, 1, 5) + frame(headersFrame, 3, 5)[:7], 1},
	} {
		for _, size := range []int{1, 2, 7, len(tc.text)} { // in pieces of
			var f frames
			opened := int64(0)
			for piece := range slices.Chunk([]byte(tc.text), size) {
				opened += f.read(piece)
			}
			if opened != tc.opened {
				t.Errorf("%s, in pieces of %d: %d requests, want %d", name, size, opened, tc.opened)
			}
		}
	}
}
