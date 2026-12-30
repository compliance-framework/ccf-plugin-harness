package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
)

// headOfCall opens a stream with a call of an operation.
func headOfCall(t *testing.T, stream uint32, op string, more ...string) string {
	t.Helper()
	var out strings.Builder
	for _, line := range append([]string{":method POST", ":scheme https", ":path /" + op, ":authority " + depotHost, "content-type application/grpc", "te trailers", "authorization Bearer " + token}, more...) {
		name, value, _ := strings.Cut(line, " ")
		if len(name) >= 127 || len(value) >= 127 {
			t.Fatalf("%s is too long for one byte", line)
		}
		out.WriteString("\x00" + string(rune(len(name))) + name + string(rune(len(value))) + value) // written out, and not kept
	}
	return frameOf(headersFrame, 4, stream, out.String())
}

// wire is a client that sends frames of its own making, and reads what comes.
func (d *depot) wire(t *testing.T, way string) net.Conn {
	t.Helper()
	config := &tls.Config{RootCAs: pool(d.setup), NextProtos: []string{"h2"}, ServerName: "localhost"}
	var c net.Conn
	var err error
	switch way {
	case "TLS":
		c, err = tls.Dial("tcp", strings.TrimPrefix(d.URL(), "http://"), config)
	case "no TLS":
		c, err = net.Dial("tcp", strings.TrimPrefix(d.URL(), "http://"))
	case "forward":
		config.ServerName = depotHost
		c = tls.Client(tunnelTo(t, d.setup, depotHost), config)
	}
	if err == nil {
		_, err = io.WriteString(c, preface+frameOf(4, 0, 0, ""))
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// oneCrate is a request for a crate as it goes over the wire.
func (d *depot) oneCrate(t *testing.T) string {
	t.Helper()
	data, err := proto.Marshal(d.message(t, getCrate, false, `{"name": "depots/north/crates/a"}`))
	if err != nil {
		t.Fatal(err)
	}
	return string(grpcwire.Frame(nil, data))
}

// frameListener reads what the server says over HTTP/2, and waits for a frame of one kind.
type frameListener struct {
	frames frames
	heard  chan struct{} // closed when it came
}

func listenFor(kind byte) *frameListener {
	l := &frameListener{heard: make(chan struct{})}
	first := sync.OnceFunc(func() { close(l.heard) })
	l.frames = frames{started: true, over: func(k byte, _ uint32, _ []byte) {
		if k == kind {
			first()
		}
	}}
	return l
}

func (l *frameListener) Write(b []byte) (int, error) { l.frames.read(b); return len(b), nil }

// A call that ends because the proxy's server refuses what the client sends was not taken back, and nobody can judge it.
func TestACallThatTheServerRefusesInTheMiddle(t *testing.T) {
	const incomplete = "request-incomplete"
	for name, tc := range map[string]struct {
		head []string
		then func(message string) string
		ends bool // the client closes the connection
		want string
	}{
		"more than its length":   {[]string{"content-length 3"}, func(m string) string { return frameOf(0, 1, 1, m) }, false, incomplete},
		"the same, and it goes":  {[]string{"content-length 3"}, func(m string) string { return frameOf(0, 1, 1, m) }, true, incomplete},
		"less than its length":   {[]string{"content-length 300"}, func(m string) string { return frameOf(0, 1, 1, m) }, false, incomplete},
		"a window of nothing":    {nil, func(string) string { return frameOf(8, 0, 1, "\x00\x00\x00\x00") }, false, incomplete},
		"a broken ping":          {nil, func(string) string { return frameOf(6, 0, 0, "\x00") }, false, incomplete},
		"a frame out of order":   {nil, func(string) string { return frameOf(9, 4, 1, "") }, false, incomplete},
		"the call is taken back": {nil, func(string) string { return frameOf(3, 0, 1, "\x00\x00\x00\x08") }, false, contract.ClientGone},
		"the connection ends":    {nil, func(string) string { return "" }, true, contract.ClientGone},
	} {
		for _, way := range ways {
			t.Run(name+", "+way, func(t *testing.T) {
				t.Parallel()
				asked := make(asking, 1)
				d := startDepot(t, inMode(way), asked.watch)
				c := d.wire(t, way)
				say := func(text string) {
					if _, err := io.WriteString(c, text); err != nil {
						t.Error(err)
					}
				}
				say(headOfCall(t, 1, getCrate, tc.head...))
				asked.wait(t)
				refused := listenFor(resetFrame)
				go func() { _, _ = io.Copy(refused, c); _ = c.Close() }() // a client leaves when the server says that it is over
				say(tc.then(d.oneCrate(t)))
				if tc.ends && tc.want == incomplete {
					// net/http closes a connection on which it cannot write, and does not read what the client had sent before it went.
					// So nobody sees the frame of a client that goes at once, and that one has only gone.
					select {
					case <-refused.heard:
					case <-time.After(long):
						t.Errorf("after %v the server has not refused the frame", long)
					}
				}
				if tc.ends {
					_ = c.Close()
				}
				soon(t, "a record", func() bool { return len(d.records(t)) > 0 })
				got := d.ends(t)
				if all := d.records(t); len(all) != 1 || all[0].Error != tc.want {
					t.Fatalf("%d records, the first %+v", len(all), all[0])
				}
				if want := map[bool][]string{true: {incomplete + ", once"}}[tc.want == incomplete]; !slices.Equal(got.NotJudged, want) || len(got.Reasons) != 0 {
					t.Errorf("got %+v", got)
				}
			})
		}
	}
}

// Over HTTP/1.1 a client takes nothing back: a request that ends too early is one that was not whole.
func TestHalfACallOverHTTP1(t *testing.T) {
	d := startDepot(t)
	c, err := net.Dial("tcp", strings.TrimPrefix(d.URL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(c, "POST /%s HTTP/1.1\r\nHost: x\r\nContent-Type: application/grpc\r\nAuthorization: Bearer %s\r\nContent-Length: 50\r\n\r\nabc", getCrate, token); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if got := d.ends(t); !slices.Equal(got.NotJudged, []string{"request-incomplete, once"}) || len(got.Reasons) != 0 {
		t.Errorf("got %+v", got)
	}
}

// A client of REST sends its request in one go, so half of one is a mistake over HTTP/2 too.
func TestHalfARequestOfREST(t *testing.T) {
	asked := make(asking, 1)
	s := start(t, asked.watch)
	c, base := speaker(t, s, "https", 2)
	ctx, cancel := context.WithCancel(t.Context())
	body, writer := io.Pipe()
	defer func() { _ = writer.Close() }()
	go func() { _, _ = io.WriteString(writer, "{") }()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/orgs/a/members", body)
	if err != nil {
		t.Fatal(err)
	}
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		if resp, err := c.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	asked.wait(t)
	cancel()
	<-gone
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := s.judge(t, "none"); !slices.Equal(got.NotJudged, []string{"request-incomplete, once"}) || len(got.Reasons) != 0 {
		t.Errorf("got %+v", got)
	}
}

// Of a call that is refused early only the first message is read. What follows it on the connection is no request.
func TestARefusedStreamOverHTTP1(t *testing.T) {
	d := startDepot(t)
	c, err := net.Dial("tcp", strings.TrimPrefix(d.URL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := fmt.Fprintf(c, "POST /x.Y/Z HTTP/1.1\r\nHost: x\r\nContent-Type: application/grpc\r\nAuthorization: Bearer %s\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n%s\r\n"+
		"3\r\nabc\r\n0\r\n\r\nGET /v1/depots/north/crates HTTP/1.1\r\nHost: x\r\n\r\n", token, grpcwire.Frame(nil, nil)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	_, _ = io.Copy(io.Discard, c)
	got := d.ends(t)
	if all := d.records(t); !resp.Close || len(all) != 1 || all[0].Verdict != contract.UnknownOperation || len(got.NotJudged) != 0 || len(got.Reasons) != 1 {
		t.Errorf("%d records, closed %v, %+v", len(all), resp.Close, got)
	}
}

// What a client of gRPC owes at the end of a run, see TestAClientThatTheEndWaitsFor. A call without an end is one.
func TestACallThatTheEndWaitsFor(t *testing.T) {
	event := map[string]any{"crate": crate(strings.Repeat("x", 20000))}
	patient := func(o *Options) { o.patience = 200 * time.Millisecond }
	d := startDepot(t, patient)
	d.stub.does(d.says(200, slices.Repeat([]any{event}, 50), nil))
	stream, err := d.dial(t, "TLS").NewStream(signedIn(t.Context()), &grpc.StreamDesc{ServerStreams: true}, "/"+watchCrates)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(stream.SendMsg(d.message(t, watchCrates, false, `{"parent": "depots/north"}`)), stream.CloseSend(), stream.RecvMsg(d.message(t, watchCrates, true, `{}`))); err != nil {
		t.Fatal(err)
	}
	if err := d.closeWithin(t, long); err == nil || !strings.HasSuffix(err.Error(), "does not read its answer to the end. Read it and close the body, or cancel the call: "+watchCrates) {
		t.Errorf("a stream that is not read: %v", err)
	}

	asked := make(asking, 1)
	d = startDepot(t, patient, asked.watch)
	if _, err := io.WriteString(d.wire(t, "TLS"), headOfCall(t, 1, getCrate)+frameOf(0, 0, 1, d.oneCrate(t))); err != nil {
		t.Fatal(err)
	}
	asked.wait(t)
	if err := d.closeWithin(t, long); err == nil || !strings.HasSuffix(err.Error(), "has not ended its request. End it, or cancel the call: "+getCrate) || d.stub.count() != 0 {
		t.Errorf("a request without an end: %v", err)
	}
}

// Metadata whose name ends in -bin is in base64 on its way, with or without padding, and can have several values in a line.
func TestARealTokenInMetadata(t *testing.T) {
	secret := "ghp_" + strings.Repeat("a1B2", 9)
	raw := base64.RawStdEncoding.EncodeToString
	for name, tc := range map[string]struct {
		header, value string
		foreign       bool
	}{
		"plain":                  {"x-trace", secret, true},
		"binary":                 {"x-trace-bin", raw([]byte(secret)), true},
		"among bytes":            {"x-trace-bin", raw([]byte("\x0a\x28" + secret + "\x10\x01")), true},
		"with padding":           {"x-trace-bin", base64.StdEncoding.EncodeToString([]byte("an " + secret)), true},
		"the second of two":      {"x-trace-bin", "AAEC, " + raw([]byte(secret)), true},
		"plain, and named -bin":  {"x-trace-bin", secret, true},
		"the emulator's":         {"x-trace-bin", raw([]byte(token)), false},
		"other bytes":            {"x-trace-bin", raw([]byte("\x00\x01\x02 a trace")), false},
		"base64 in another name": {"x-trace", raw([]byte(secret)), true}, // nobody has to say that it is
	} {
		d := startDepot(t)
		if _, err := io.WriteString(d.wire(t, "TLS"), headOfCall(t, 1, getCrate, tc.header+" "+tc.value)+frameOf(0, 1, 1, d.oneCrate(t))); err != nil {
			t.Fatal(err)
		}
		soon(t, "a record", func() bool { return len(d.records(t)) > 0 })
		if got := strings.Contains(kinds(d.lastRecord(t)), contract.ReqForeignCredential); got != tc.foreign || tc.foreign != (d.stub.count() == 0) {
			t.Errorf("%s: %+v, and the emulator got %d requests", name, d.lastRecord(t), d.stub.count())
		}
	}
}
