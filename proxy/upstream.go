package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const (
	maxResponse     = 50 << 20
	upstreamTimeout = 2 * time.Minute
)

// dialFunc opens a connection, as net.Dialer.DialContext does.
type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// upstream is the emulator. It is the only address that the proxy ever opens a connection to: the
// address is resolved once, and whatever a request names, the connection goes there.
type upstream struct {
	url     *url.URL
	address string // the resolved one
	client  http.RoundTripper
}

func newUpstream(ctx context.Context, raw string, allowPrivate bool, dial dialFunc) (*upstream, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" || strings.Trim(u.Path, "/") != "" || u.User != nil || u.RawQuery != "" {
		return nil, fmt.Errorf("the upstream must be the address of an emulator, such as http://127.0.0.1:18090")
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil {
		return nil, fmt.Errorf("%w: %s cannot be resolved", ErrUnreachable, u.Host)
	}
	var chosen netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		allowed := ip.IsLoopback() || allowPrivate && ip.IsPrivate()
		if !allowed {
			return nil, fmt.Errorf("the upstream %s is not on this machine (a private address needs --allow-private-upstream), and harness sends requests nowhere else", u.Host)
		}
		if !chosen.IsValid() || chosen.Is6() && ip.Is4() {
			chosen = ip
		}
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	up := &upstream{url: &url.URL{Scheme: "http", Host: u.Host}, address: net.JoinHostPort(chosen.String(), port)}
	up.client = &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx, "tcp", up.address) },
		// A connection for each request: on one that is used again Go repeats a request that the emulator
		// cut off, and a fault that was planted once would not be seen.
		DisableKeepAlives:  true,
		DisableCompression: true,
	}
	return up, nil
}

// ErrUnreachable is an emulator that cannot be reached.
var ErrUnreachable = errors.New("emulator-unreachable")

var (
	errTooLarge     = errors.New("response-too-large")
	errDisconnected = errors.New("emulator-disconnected")
	errTimeout      = errors.New("emulator-timeout")
	errClientGone   = errors.New(contract.ClientGone)
)

// send passes a client's request on.
func (u *upstream) send(ctx context.Context, req *codec.Request, header http.Header) (*codec.Response, error) {
	return u.sendTo(ctx, u.url.Host, req, header)
}

// ask is a question of the proxy itself to the admin API. That answers only who calls it by a name of its own machine, and
// upstream can be the address of another container.
func (u *upstream) ask(ctx context.Context, method, path string, body []byte) (*codec.Response, error) {
	header := http.Header{}
	if body != nil {
		header.Set("Content-Type", "application/json")
	}
	return u.sendTo(ctx, "localhost", &codec.Request{Method: method, Path: path, Body: body}, header)
}

// sendTo passes a request to the emulator and reads the whole answer. Its errors are the words that a
// record has under error.
func (u *upstream) sendTo(ctx context.Context, host string, req *codec.Request, header http.Header) (*codec.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, upstreamTimeout)
	defer cancel()
	out, err := http.NewRequestWithContext(ctx, req.Method, u.url.String(), bytes.NewReader(req.Body))
	if err != nil {
		return nil, ErrUnreachable
	}
	out.URL.RawPath, out.URL.RawQuery = req.Path, req.RawQuery
	if out.URL.Path, err = url.PathUnescape(req.Path); err != nil {
		return nil, ErrUnreachable
	}
	out.Header, out.Host = header, host
	resp, err := u.client.RoundTrip(out)
	if err != nil {
		if errors.Is(context.Cause(ctx), errClientGone) {
			return nil, errClientGone
		}
		if e, ok := errors.AsType[*net.OpError](err); ok && e.Op == "dial" {
			return nil, ErrUnreachable
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errTimeout
		}
		return nil, errDisconnected
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil && errors.Is(context.Cause(ctx), errClientGone) {
		return nil, errClientGone
	}
	if err != nil {
		return nil, errDisconnected
	}
	if len(body) > maxResponse {
		return nil, errTooLarge
	}
	maps.DeleteFunc(resp.Trailer, func(_ string, values []string) bool { return len(values) == 0 }) // announced, and never sent
	return &codec.Response{Status: resp.StatusCode, Header: resp.Header, Trailer: resp.Trailer, Body: body}, nil
}

// hopByHop are the headers of one connection. Accept-Encoding is among them because the emulator has to
// answer with a body that can be read.
var hopByHop = []string{
	"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "Te", "Trailer",
	"Transfer-Encoding", "Upgrade", "Accept-Encoding",
}

// forwardedHeader is the header that a request is sent on with. base is the address that the client
// used, so that the emulator can make links to it.
func forwardedHeader(h http.Header, base *url.URL) http.Header {
	out := h.Clone()
	dropHopByHop(out)
	for name := range out {
		if strings.HasPrefix(name, "X-Harness-") || strings.HasPrefix(name, "X-Forwarded-") || name == "Forwarded" {
			delete(out, name)
		}
	}
	if out.Get("User-Agent") == "" {
		out["User-Agent"] = nil // or else Go puts its own
	}
	out.Set("X-Forwarded-Proto", base.Scheme)
	out.Set("X-Forwarded-Host", base.Host)
	if base.Path != "" {
		out.Set("X-Forwarded-Prefix", base.Path)
	}
	forwardCall(out, h)
	return out
}

func dropHopByHop(h http.Header) {
	for _, list := range h.Values("Connection") {
		for name := range strings.SplitSeq(list, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range hopByHop {
		h.Del(name)
	}
}
