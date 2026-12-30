package proxy

import (
	"crypto/tls"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// The modes. They say what the forward listener is for: a way in, or a trap.
const (
	ModeEndpoint = "endpoint"
	ModeForward  = "forward"
)

// listenForward starts the listener that HTTPS_PROXY points to.
func (p *Proxy) listenForward(address string) error {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	p.forward = l
	p.inner = &tunnels{conns: make(chan net.Conn), closed: make(chan struct{}), addr: l.Addr()}
	inner := p.ledger.server(p.serveTunnel)
	inner.Protocols = bothVersions()
	p.servers = append(p.servers, inner)
	go func() { _ = inner.Serve(p.inner) }()

	// One that sends no request has taken the listener for the vendor itself.
	p.serve(l, p.serveForward, func() { p.reported(p.options.Report.Escape("", "unknown", time.Now(), false)) })
	return nil
}

// serveForward answers a client that has the proxy as its HTTPS_PROXY. In forward mode a connection to
// one of the vendor's hosts is served; everything else missed the endpoint.
func (p *Proxy) serveForward(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	host = normalHost(host)
	if p.options.Mode != ModeForward || r.Method != http.MethodConnect || err != nil || port != "443" || !p.routes.Mapped(host) {
		p.escape(w, r)
		return
	}
	conn, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil { // the client speaks HTTP/2 to the proxy, which it does not offer
		p.escape(w, r)
		return
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}, // as the client chooses
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return p.authority.leaf(host) }}
	c := p.ledger.handOver(r.Context(), &tunnel{Conn: conn, buffered: buffered.Reader, host: host}, config, p.tunnelOver)
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		_ = conn.Close() // the ledger settles it at the end
		return
	}
	p.inner.add(newSecured(c))
}

// tunnelOver records a connection to one of the vendor's hosts that came to nothing: a client that does
// not trust the run's authority looks like one that made no call.
func (p *Proxy) tunnelOver(c *connection) {
	t := c.Conn.(*tunnel) // serveForward adds nothing else
	switch {
	case c.active.Load() && !c.served.Load(), c.opened.Load() > c.handled.Load():
		p.unread(ModeForward, t.host, "request-not-readable")
	case c.ever.Load():
	case c.refused.Load():
		p.unread(ModeForward, t.host, "tls-failed")
	case c.http2.Load() && !c.half.Load():
		p.mu.Lock()
		defer p.mu.Unlock()
		p.ready = append(p.ready, t.host)
	default:
		p.tunnelled(t.host, false)
	}
}

func (p *Proxy) tunnelled(host string, used bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tunnels[host] = p.tunnels[host] || used
}

// silentHosts records the hosts that a client opened connections to and never asked anything. One such
// connection beside others that were used is a spare one. When there is nothing else, the client can have
// refused the certificate after TLS was through. One that speaks HTTP/2 inside has not: a client library can connect when
// it is made. Its connection counts only when nobody asked any host anything.
func (p *Proxy) silentHosts() {
	p.mu.Lock()
	hosts, ready := maps.Clone(p.tunnels), p.ready
	p.mu.Unlock()
	if !slices.Contains(slices.Collect(maps.Values(hosts)), true) {
		for _, host := range ready {
			hosts[host] = false
		}
	}
	for _, host := range slices.Sorted(maps.Keys(hosts)) {
		if !hosts[host] {
			p.unread(ModeForward, host, "tunnel-without-request")
		}
	}
}

func normalHost(host string) string { return strings.ToLower(strings.TrimSuffix(host, ".")) }

// serveTunnel answers inside a connection to one of the vendor's hosts.
func (p *Proxy) serveTunnel(w http.ResponseWriter, r *http.Request) {
	host := r.Context().Value(connectionKey{}).(*connection).Conn.(*tunnel).host
	p.tunnelled(host, true)
	if r.ProtoMajor == 1 {
		// net/http tells of the start of a request only on a new connection. What it cannot read on one
		// that is used again it would answer without a word to anybody.
		w.Header().Set("Connection", "close")
	}
	named := r.Host
	if h, port, err := net.SplitHostPort(named); err == nil && port == "443" {
		named = h
	}
	if r.Method == http.MethodConnect || normalHost(named) != host { // another host behind the one that was asked for
		p.escape(w, r)
		return
	}
	p.serveExchange(w, r, host, &url.URL{Scheme: "https", Host: host})
}
