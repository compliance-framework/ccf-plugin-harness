package proxy

import (
	"crypto/tls"
	"net"
	"net/http"
	"slices"
	"sync/atomic"
)

// listenEndpoint serves the clients that use the proxy's address as the vendor's. Its one port speaks HTTP/1.1 and HTTP/2,
// with TLS and without, so that a client needs its address and nothing else.
func (p *Proxy) listenEndpoint() {
	config := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}, // as the client chooses
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return p.authority.machine() }}
	s := p.ledger.server(p.serveEndpoint)
	s.Protocols = bothVersions()
	p.listeners, p.servers = append(p.listeners, p.endpoint), append(p.servers, s)
	go func() { // it returns when Close closes the listener
		_ = s.Serve(&doorway{listener: listener{Listener: p.endpoint, ledger: p.ledger}, over: p.endpointOver, config: config})
	}()
}

// bothVersions are HTTP/1.1 and HTTP/2, for a server whose connections have no TLS, or have it taken off already.
func bothVersions() *http.Protocols {
	out := new(http.Protocols)
	out.SetHTTP1(true)
	out.SetUnencryptedHTTP2(true)
	return out
}

// doorway is the endpoint's listener.
type doorway struct {
	listener
	over   func(*connection)
	config *tls.Config
}

func (d *doorway) Accept() (net.Conn, error) {
	c, err := d.accept(d.over)
	if err != nil {
		return nil, err
	}
	return &incoming{Conn: c.Conn, c: c, config: d.config, frames: frames{over: c.heard}, said: frames{started: true, over: c.told}}, nil
}

// incoming is a connection to the endpoint. Its first byte tells whether the client speaks TLS. The server gets it as a
// connection without TLS, as it gets one of a tunnel, and what counts for the ledger is what is said inside.
type incoming struct {
	net.Conn // the client's, below the ledger's
	c        *connection
	config   *tls.Config
	begun    bool // the first byte is there. Only who reads knows it
	tls      atomic.Pointer[tls.Conn]
	frames   frames
	said     frames // by the server
}

const tlsRecord = 0x16 // the type of the first record of a handshake; no request begins with it

func (i *incoming) Read(b []byte) (int, error) {
	read := i.read
	if i.frames.started {
		read = func(b []byte) (int, error) { return i.c.readOn(i.read, b) }
	}
	n, err := read(b)
	if n > 0 {
		i.c.read.Store(true)
		i.c.opened.Add(i.frames.read(b[:n]))
		if i.frames.started {
			i.c.http2.Store(true)
		}
		i.c.half.Store(i.frames.begun)
	}
	return n, err
}

func (i *incoming) read(b []byte) (int, error) {
	if t := i.tls.Load(); t != nil {
		return t.Read(b)
	}
	n, err := i.Conn.Read(b)
	if i.begun || n == 0 || b[0] != tlsRecord {
		i.begun = i.begun || n > 0
		return n, err
	}
	i.begun = true
	i.c.secure.Store(true)
	t := tls.Server(&replayed{Conn: i.Conn, first: slices.Clone(b[:n])}, i.config)
	i.tls.Store(t)
	if err := t.Handshake(); err != nil { //nolint:noctx // the server has set a deadline for the first request
		if !isEnd(err) {
			i.c.refused.Store(true)
		}
		return 0, err
	}
	i.c.shaken.Store(true)
	return t.Read(b)
}

// Write sees the answers that net/http gives by itself, as that of a connection does.
func (i *incoming) Write(b []byte) (int, error) {
	if !i.c.served.Load() {
		i.c.read.Store(true)
	}
	if i.c.http2.Load() {
		i.said.read(b)
	}
	if t := i.tls.Load(); t != nil {
		return t.Write(b)
	}
	return i.Conn.Write(b)
}

func (i *incoming) Close() error {
	if t := i.tls.Load(); t != nil {
		return t.Close()
	}
	return i.Conn.Close()
}

// replayed gives once more what was read of a connection.
type replayed struct {
	net.Conn
	first []byte
}

func (r *replayed) Read(b []byte) (int, error) {
	if len(r.first) > 0 {
		n := copy(b, r.first)
		r.first = r.first[n:]
		return n, nil
	}
	return r.Conn.Read(b)
}

// endpointOver records a connection to the endpoint of which something was lost. Over HTTP/2 only the frames tell: a
// client that asks nothing sends some too, and the server calls such a connection idle.
func (p *Proxy) endpointOver(c *connection) {
	lost := func(why string) { p.unread(ModeEndpoint, "", why) }
	switch {
	case c.refused.Load():
		lost("tls-failed")
	case c.secure.Load() && !c.shaken.Load():
		p.quiet("request-not-readable")
	case c.opened.Load() > c.handled.Load(), c.half.Load() && !c.ever.Load(), !c.http2.Load() && c.read.Load() && !c.served.Load():
		lost("request-not-readable")
	case !c.secure.Load():
	case c.http2.Load() || c.ever.Load():
		p.mu.Lock()
		defer p.mu.Unlock()
		p.trusted = true
	default:
		p.quiet("connection-without-request")
	}
}

// quiet keeps a connection to the endpoint that came to nothing, without a word of its client: that can be a spare one, or
// a call that was taken back. It can as well be a client that refuses the certificate, and only another one that was used
// tells.
func (p *Proxy) quiet(why string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.silent = append(p.silent, why)
}

// silentClients records the connections of quiet, when no client that speaks TLS got through to the endpoint.
func (p *Proxy) silentClients() {
	p.mu.Lock()
	silent, trusted := p.silent, p.trusted
	p.mu.Unlock()
	if trusted {
		return
	}
	for _, why := range silent {
		p.unread(ModeEndpoint, "", why)
	}
}

// scheme is that of the address that the client of a request used.
func scheme(r *http.Request) string {
	if c, _ := r.Context().Value(connectionKey{}).(*connection); c != nil && c.secure.Load() {
		return "https"
	}
	return "http"
}
