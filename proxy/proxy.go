package proxy

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/admin"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/google"
	"github.com/compliance-framework/ccf-plugin-harness/internal/hostmap"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

const maxRequest = 10 << 20

// Options are what a proxy works with.
type Options struct {
	Folder       *contract.Folder
	Report       *report.Writer
	Upstream     string       // the emulator's address
	AllowPrivate bool         // the emulator may be on a private network, and not only on this machine
	Listen       string       // the address for clients, such as 127.0.0.1:0
	Mode         string       // ModeEndpoint, the default, or ModeForward
	Forward      string       // the address that HTTPS_PROXY points to; empty: there is none
	CAFile       string       // where to write what a client has to trust, for Forward
	Roots        []byte       // the PEM of the roots that go before the run's own authority in CAFile
	Credentials  *Credentials // the emulator's; without them no JWT is accepted
	Authority    *Authority   // of the process; nil: the run has its own
	Names        []string     // of the endpoint, beside localhost, that its certificate has: words without a dot, such as the name of a service in compose
	OwnAddresses bool         // the certificate also has the private addresses of the machine, for clients on a network without names
	PublicURL    string       // how clients reach it, when that is not the address that they send
	OtherScope   bool         // the scope is not the folder's own, so it is not compared with the emulator's
	Run          string       // the name of this run, for contract.RunHeader; empty: there is none
	Log          func(string)
	Watch        Watcher // nil: nobody does

	dial     dialFunc      // for tests
	goneWait time.Duration // the same; empty: closingWait
	patience time.Duration // the same; empty: patience
	took     func()        // for a test, which wants to know when a client took a piece of its answer
}

// Watcher sees the exchanges of a run while they happen. A conformance suite has one, because a client of gRPC has no
// transport that it could look into.
type Watcher interface {
	// Asked sees a request before anybody reads it, and can change its headers.
	Asked(*http.Request)
	// Answered has an exchange that is in the reports, before the client gets its answer. refused is the status of an answer
	// that the proxy gives by itself, or 0.
	Answered(e report.Exchange, refused int)
}

// Proxy is a running proxy.
type Proxy struct {
	options  Options
	routes   hostmap.Map
	upstream *upstream
	public   *url.URL // nil without PublicURL
	endpoint net.Listener

	ledger    *ledger
	listeners []net.Listener // of clients
	servers   []*http.Server

	forward   net.Listener // nil without Options.Forward
	inner     *tunnels
	authority *Authority

	ending context.Context // over when the run ends
	end    context.CancelFunc

	mu      sync.Mutex
	err     error           // the first failure to write a report
	owing   []error         // the calls that waited for their client when the run ended
	tunnels map[string]bool // the hosts of tunnels, and whether one of them had a request
	escaped map[string]bool // the hosts of escapes that were named already
	silent  []string        // what became of the connections to the endpoint that began with TLS and asked nothing
	trusted bool            // a client got through to the endpoint by TLS
	ready   []string        // the hosts to which a client spoke HTTP/2 and that it asked nothing
}

// Start listens and serves until Close.
func Start(ctx context.Context, o Options) (*Proxy, error) {
	if o.dial == nil {
		o.dial = dialer()
	}
	if o.Mode == "" {
		o.Mode = ModeEndpoint
	}
	if o.Mode != ModeEndpoint && o.Mode != ModeForward || o.Mode == ModeForward && o.Forward == "" {
		return nil, fmt.Errorf("the mode is endpoint, or forward with an address to listen on")
	}
	if o.Mode == ModeForward && o.Authority != nil {
		return nil, fmt.Errorf("the authority of a process signs for no host of a vendor, so the mode forward needs one of the run")
	}
	if o.Authority != nil && (len(o.Names) > 0 || o.OwnAddresses) {
		return nil, fmt.Errorf("the authority of a process signs for this machine only, so a proxy with other names needs one of the run")
	}
	if err := checkNames(o.Names); err != nil {
		return nil, err
	}
	if o.Log == nil {
		o.Log = func(string) {}
	}
	if o.Folder.SignIn.Has(contract.AuthJWTBearer) {
		if err := o.Credentials.readyForJWT(o.Folder.SignIn); err != nil {
			return nil, err
		}
	}
	p := &Proxy{options: o, ledger: newLedger(), tunnels: map[string]bool{}, escaped: map[string]bool{}}
	if p.options.goneWait == 0 {
		p.options.goneWait = closingWait
	}
	if p.options.patience == 0 {
		p.options.patience = patience
	}
	p.ending, p.end = context.WithCancel(context.Background())
	var err error
	if p.routes, err = hostmap.New(o.Folder); err != nil {
		return nil, err
	}
	if p.upstream, err = newUpstream(ctx, o.Upstream, o.AllowPrivate, o.dial); err != nil {
		return nil, err
	}
	if o.PublicURL != "" {
		p.public, err = url.Parse(o.PublicURL)
		if err != nil || p.public.Host == "" || p.public.Scheme != "http" && p.public.Scheme != "https" || strings.Trim(p.public.Path, "/") != "" {
			return nil, fmt.Errorf("the public URL must be an address without a path, such as http://proxy:18080")
		}
		p.public.Path = ""
	}
	if p.authority = o.Authority; p.authority == nil {
		var own []net.IP
		if o.OwnAddresses {
			if own, err = privateAddresses(); err != nil {
				return nil, err
			}
		}
		if p.authority, err = authorityOf(p.routes.Hosts(), o.Names, own); err != nil {
			return nil, err
		}
	}
	if o.CAFile != "" {
		if err := files.Replace(filepath.Dir(o.CAFile), files.PEM(filepath.Base(o.CAFile), p.authority.bundle(o.Roots), 0o644)); err != nil {
			return nil, err
		}
	}
	if p.endpoint, err = net.Listen("tcp", o.Listen); err != nil {
		return nil, err
	}
	p.listenEndpoint()
	if o.Forward != "" {
		if err := p.listenForward(o.Forward); err != nil {
			return nil, errors.Join(err, p.Close(ctx))
		}
	}
	return p, nil
}

// serve answers the clients of a listener. lost hears of a connection that brought something which became
// no request.
func (p *Proxy) serve(l net.Listener, h http.HandlerFunc, lost func()) {
	s := p.ledger.server(h)
	p.listeners, p.servers = append(p.listeners, l), append(p.servers, s)
	go func() { _ = s.Serve(listener{l, p.ledger, lost}) }() // it returns when Close closes the listener
}

// unread records a call that nobody could read. It is not known what the client wanted, so the run cannot
// be judged.
func (p *Proxy) unread(mode, host, why string) {
	p.reported(p.options.Report.Add(report.Exchange{Time: time.Now(), Mode: mode, Host: host, Request: &codec.Request{}, Error: why}))
}

// URL is the address for clients, without a slash at its end.
func (p *Proxy) URL() string { return "http://" + p.endpoint.Addr().String() }

// Address is the same as host:port, for a client of gRPC.
func (p *Proxy) Address() string { return p.endpoint.Addr().String() }

// ForwardURL is the address for HTTPS_PROXY; empty when there is none.
func (p *Proxy) ForwardURL() string {
	if p.forward == nil {
		return ""
	}
	return "http://" + p.forward.Addr().String()
}

// ClosingTime is what Close can need. A scenario can tell the emulator to take 90 seconds for an answer, and a
// client that waits for it gets it.
const ClosingTime = 100 * time.Second

// Close waits for what is under way, and accounts for every connection. With an error the run has no
// complete record.
func (p *Proxy) Close(ctx context.Context) error {
	p.end()
	err := p.ledger.drain(ctx, p.listeners)
	for _, s := range p.servers {
		err = errors.Join(err, s.Shutdown(ctx), s.Close())
	}
	p.ledger.close()
	p.silentHosts()
	p.silentClients()
	p.mu.Lock()
	defer p.mu.Unlock()
	return errors.Join(append(p.owing, p.err, err)...)
}

func (p *Proxy) reported(err error) {
	if err == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err == nil {
		p.err = fmt.Errorf("the reports are not complete: %w", err)
		p.options.Log(p.err.Error())
	}
}

// serveEndpoint answers a client that uses the proxy's address as the vendor's.
func (p *Proxy) serveEndpoint(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect || r.URL.Host != "" && !p.isOwnHost(r.URL.Host):
		p.escape(w, r) // the client has the endpoint as its HTTP proxy
	case r.URL.Path == contract.ReadyPath:
		p.serveReady(w, r)
	default:
		base := &url.URL{Scheme: scheme(r), Host: r.Host}
		if p.public != nil {
			base = p.public
		}
		p.serveExchange(w, r, "", base)
	}
}

func (p *Proxy) isOwnHost(host string) bool {
	return host == p.endpoint.Addr().String() || p.public != nil && host == p.public.Host
}

// escape refuses a request that did not come in as the vendor's, and dials nothing.
func (p *Proxy) escape(w http.ResponseWriter, r *http.Request) {
	host := cmp.Or(r.URL.Host, r.Host)
	if google.AsksForMetadata(r) {
		host = google.MetadataHost + ":80"
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		port := "443"
		if r.URL.Scheme == "http" {
			port = "80"
		}
		host = net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	name, _, _ := net.SplitHostPort(host)
	unmapped := p.options.Mode == ModeForward && !p.routes.Mapped(normalHost(name))
	p.firstEscape(host)
	p.reported(p.options.Report.Escape(r.Method, host, time.Now(), unmapped))
	w.Header().Set("Connection", "close")
	p.refuse(w, r, "", http.StatusForbidden, "harness: this call did not come in through the configured endpoint")
}

// firstEscape says at once that a client missed the endpoint. One of gRPC tries again until its deadline, and looks as if it
// hangs.
func (p *Proxy) firstEscape(host string) {
	host = report.Mask(host)
	p.mu.Lock()
	before := p.escaped[host] || len(p.escaped) >= maxEscapes
	if !before {
		p.escaped[host] = true
	}
	p.mu.Unlock()
	if !before {
		p.options.Log("a call to " + host + " missed the endpoint, and is refused")
	}
}

// maxEscapes is how many hosts are named at once. The reports have all of them.
const maxEscapes = 20

// refuse answers in the place of the emulator, in the form of a specification's errors.
func (p *Proxy) refuse(w http.ResponseWriter, r *http.Request, spec string, status int, message string) {
	if isCall(r.Header) {
		refuseCall(w, status, message)
		return
	}
	var body []byte
	mediaType := "application/json; charset=utf-8"
	if aws := p.aws(spec); aws != nil {
		mediaType, body = aws.Refusal(status, message)
	} else if s := p.options.Folder.Specs[spec]; s != nil && s.Format == contract.FormatProtobuf { // harness.yaml has no form for it
		body, _ = json.Marshal(restError(status, message)) // numbers and texts
	} else {
		body, _ = p.options.Folder.Config.ErrorBody(spec, status, "", message, "") // the loader has tried the template
	}
	w.Header().Set("Content-Type", mediaType)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// serveExchange passes one request on. host is the vendor's when the client named it, and empty when it
// uses the proxy's address. base is the address that the client used.
func (p *Proxy) serveExchange(w http.ResponseWriter, r *http.Request, host string, base *url.URL) {
	if p.options.Watch != nil {
		p.options.Watch.Asked(r)
	}
	e := report.Exchange{Time: time.Now(), Seq: new(int), Mode: ModeEndpoint, Host: host, Case: r.Header.Get(contract.CaseHeader)}
	if host != "" {
		e.Mode = ModeForward
	}
	route, vendorPath := p.routes.FindCall(host, r.Method, r.URL.EscapedPath())
	if route != nil {
		e.Spec = route.Spec
		e.Viewer, _ = route.Codec.(codec.Viewer) // also for a request that is not whole, whose report has its address
		if host == "" {
			e.Host = route.Hosts[0]
		}
		base = &url.URL{Scheme: base.Scheme, Host: base.Host, Path: route.Before(host)}
	}
	e.Request = &codec.Request{Method: r.Method, Base: base.String(), Path: vendorPath, RawQuery: r.URL.RawQuery, Header: r.Header.Clone()}

	var status int
	var message string
	var body []byte
	var err error
	early := refusedEarly(route, e.Request)
	if early {
		body = firstMessage(w, r)
	} else {
		done := p.waitFor(w, r, route, &e, owesRequest)
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
		done()
	}
	e.Request.Body = body
	if _, large := errors.AsType[*http.MaxBytesError](err); large {
		e.Error, status, message = "request-too-large", http.StatusRequestEntityTooLarge, "harness: the request is too large"
	} else if err != nil && isTakenBack(r, err) {
		p.takenBack(&e, route)
		status, message = http.StatusBadGateway, "harness: the client gave up"
	} else if err != nil {
		e.Error, status, message = "request-incomplete", http.StatusBadRequest, "harness: the request ended too early"
	}
	if e.Error == "" {
		ctx, done := p.goesOn(r.Context())
		status, message = p.judge(ctx, &e, route, base, early)
		done()
	}
	if e.Verdict == contract.UnknownOperation {
		whole := *e.Request
		whole.Path = r.URL.EscapedPath()
		if e.Hint = p.routes.Near(host, whole); e.Hint == "" && route != nil {
			if explainer, ok := route.Codec.(codec.Explainer); ok {
				e.Hint = report.Mask(explainer.WhyUnknown(e.Request))
			}
		}
	}
	e.Duration = time.Since(e.Time)
	e.Auth = recordedAuth(e.Request, e.Match.Op, p.options.Credentials, p.options.Folder)
	p.options.Credentials.see(&e, p.options.Folder.SignIn)
	p.reported(p.options.Report.Add(e)) // before the client goes on, so that it finds its record
	if p.options.Watch != nil {
		p.options.Watch.Answered(e, status)
	}
	w = &taker{ResponseWriter: w, took: p.options.took}
	defer p.waitFor(w, r, route, &e, owesReading)()
	switch {
	case (e.Error == errDisconnected.Error() || e.Error == contract.DisconnectPlanned) && isCall(r.Header):
		// What a client of gRPC says of a connection that ends. Its other calls share the one that it has.
		p.refuse(w, r, e.Spec, http.StatusBadGateway, "harness: the connection to the emulator ended")
	case e.Error == errDisconnected.Error() || e.Error == contract.DisconnectPlanned:
		panic(http.ErrAbortHandler) // the client sees what the proxy saw: a connection that ends
	case message != "":
		if isTokenCall(e.Match.Op, p.options.Folder.SignIn) {
			p.refuseToken(w, r, e.Spec, status, message)
			return
		}
		if strings.HasPrefix(e.Error, "response-too-") && isCall(r.Header) {
			status = http.StatusRequestEntityTooLarge // which of the two is too large makes no difference in gRPC
		}
		p.refuse(w, r, e.Spec, status, message)
	default:
		answer(w, r, e.Response)
	}
}

// goesOn gives the context of a call. The call goes on when its client gives up, so that it is judged. At the end
// of the run an answer that nobody waits for any more has a moment left, and then the call is stopped.
func (p *Proxy) goesOn(client context.Context) (ctx context.Context, done func()) {
	ctx, cancel := context.WithCancelCause(context.WithoutCancel(client))
	stop := context.AfterFunc(p.ending, func() {
		context.AfterFunc(client, func() {
			select {
			case <-time.After(p.options.goneWait):
				cancel(errClientGone)
			case <-ctx.Done():
			}
		})
	})
	return ctx, func() { stop(); cancel(nil) }
}

// judge sends a request on when it may be, and fills in what there is to say of it. A message means that
// the proxy answers by itself, as it does to a call that is refused early.
func (p *Proxy) judge(ctx context.Context, e *report.Exchange, route *hostmap.Route, base *url.URL, early bool) (status int, message string) {
	upgrade := e.Request.Header.Get("Upgrade")
	switch {
	case own(e.Request.Path):
		status, message = http.StatusNotFound, "harness: the emulator's own addresses are not part of the vendor's API"
	case upgrade != "" && !strings.EqualFold(upgrade, "h2c"): // no specification describes what comes after it
		status, message = http.StatusForbidden, "harness: a connection cannot be upgraded"
	case route != nil:
		e.Match = route.Codec.Identify(e.Request)
		e.Names, _ = route.Codec.(codec.Namer)
	}
	if early && message == "" {
		status, message = refuseEarly(&e.Match)
	}
	scoped := e.Match.Status == codec.Scoped
	over := ""
	if scoped {
		found := route.Codec.CheckRequest(e.Request, e.Match)
		if over = overLimit(found); over == "" {
			e.Findings = levels(found)
		}
	}
	if p.findForeign(e) {
		status, message = http.StatusUnauthorized, "harness: the credential is not one that the emulator made"
	}
	if message != "" {
		e.Verdict = classify(e.Match.Status, false, e.Findings)
		return status, message
	}
	if over != "" {
		e.Error = "request-" + over
		return http.StatusRequestEntityTooLarge, "harness: the request is over a limit of the harness: " + over
	}
	if scoped {
		e.Findings = append(e.Findings, levels(p.options.Credentials.misplaced(e.Request, e.Match.Op, p.options.Folder.SignIn))...)
	}
	resp, err := p.upstream.send(ctx, e.Request, forwardedHeader(e.Request.Header, base))
	if errors.Is(err, errClientGone) && !scoped { // whatever the answer is, it does not change this
		e.Verdict = classify(e.Match.Status, false, e.Findings)
		return http.StatusBadGateway, "harness: the run is over"
	}
	if err != nil {
		e.Error = err.Error()
		return http.StatusBadGateway, "harness: no answer from the emulator: " + e.Error
	}
	gap := resp.Header.Get(contract.GapHeader)
	if gap == "" && scoped && resp.Header.Get(contract.FaultHeader) == contract.FaultDisconnect {
		// The emulator says that it was told to cut this connection. One that dies says nothing, which is
		// how the two are told apart. An emulator gains nothing by saying it of itself: the exchange
		// covers no operation, and the client has no answer.
		e.Error = contract.DisconnectPlanned
		return 0, ""
	}
	p.options.Credentials.remember(e, resp, p.options.Folder.SignIn)
	e.Response = resp
	if why := resp.Header.Get(contract.ErrorHeader); why != "" { // like one that died: this is not what the vendor does
		e.Error = contract.EmulatorFailed
		what, field, _ := strings.Cut(why, ": ")
		if failure.MatchString(what) {
			if e.Failed = what; unfit.MatchString(field) {
				e.Failed = why
			}
		}
		return 0, ""
	}
	if gap != "" {
		e.Gap = contract.ParseGap(gap)
	}
	if scoped && e.Gap == nil {
		found := route.Codec.CheckResponse(e.Request, e.Match, resp)
		if over := overLimit(found); over != "" { // like one that is too large to be taken at all
			e.Response, e.Error = nil, "response-"+over
			return http.StatusBadGateway, "harness: no answer from the emulator: " + e.Error
		}
		for _, f := range levels(found) {
			if f.Kind != contract.ResStatusUndeclared || !refuses(route.Codec, e, statusOf(e, resp)) {
				e.Findings = append(e.Findings, f)
			}
		}
	}
	e.Verdict = classify(e.Match.Status, e.Gap != nil, e.Findings)
	if scoped && e.Gap == nil {
		if shower, ok := route.Codec.(codec.Shower); ok {
			shown := shower.Shown(e.Request, e.Match, resp)
			e.Shown = &shown
		}
	}
	if scoped && e.Verdict == contract.OK {
		if pager, ok := route.Codec.(codec.Pager); ok {
			more, told := pager.More(e.Match.Op, e.Request, resp)
			if e.More, e.Silent = more, !told; more {
				e.Next = pager.Next(e.Match.Op, e.Request, resp)
			}
		}
		if teller, ok := route.Codec.(codec.Teller); ok {
			e.Has, e.Lacks = teller.Fields(e.Match.Op, resp)
			e.Untold = len(e.Has)+len(e.Lacks) == 0 && len(resp.Body) > 0
		}
		if teller, ok := route.Codec.(codec.Defaulter); ok {
			e.Unset, e.Set = teller.Defaults(e.Match.Op, resp)
		}
		if teller, ok := route.Codec.(codec.Doubter); ok {
			e.Unsure = teller.Unsure(e.Match.Op, e.Request)
		}
	}
	return 0, ""
}

// failure is what the kit says of a broken emulator. Anything else in the header is not written.
var failure = regexp.MustCompile(`^[a-z-]{1,20}( at [\w.@+-]{1,100}/[\w.@+-]{1,100}:\d{1,7})?$`)

// unfit is the place of what a message cannot hold, and the type that it wants there.
var unfit = regexp.MustCompile(`^(/[\w~@.*/-]{1,300}:|the answer) (is|has|stands|cannot|does) [\w ./-]{1,300}$`)

// whyForeign says what is wrong with a credential, and what else it can be: a password beside the emulator's own user
// can be a signature that was made with the emulator's password.
func (p *Proxy) whyForeign(h http.Header, at string) string {
	const rule = "is not one that the emulator made"
	user, password, ok := (&http.Request{Header: h}).BasicAuth()
	if c := p.options.Credentials; at == "header/authorization" && ok && c.own(user) && !c.realToken(password) && p.options.Folder.SignIn.Has(contract.AuthBasic) && p.options.Folder.SignIn.Basic == (contract.BasicAuth{}) {
		return rule + "; if the vendor has its requests signed, the password is a signature: basicAuth: { user: key, password: signed } in " + contract.ConfigFile + " says so"
	}
	if scheme, _ := codec.Authorization(h); at == "header/authorization" && scheme == "oauth" {
		return rule + "; the harness does not read the header of OAuth 1.0, whose parts are the keys and a signature: when the vendor takes the keys in the query or in headers of their own too, have the client send them there"
	}
	return rule
}

// findForeign adds a finding for each credential that is not the emulator's.
func (p *Proxy) findForeign(e *report.Exchange) (found bool) {
	for _, at := range p.foreign(e) {
		e.Findings = append(e.Findings, contract.Finding{Kind: contract.ReqForeignCredential, Level: contract.LevelFail,
			At: at, Rule: p.whyForeign(e.Request.Header, at)})
		found = true
	}
	return found
}

// foreign gives the places of a request's credentials that are not the emulator's. On a token exchange the
// shape is judged first: what is no JWT at all is reported as that, and is foreign only when it looks like a
// real token.
func (p *Proxy) foreign(e *report.Exchange) []string {
	scope := p.options.Folder.Scope
	headers := codec.AuthHeaders(p.options.Folder.SignIn)
	if id := scope.Requests.TokenExchange[contract.AuthGitHubApp]; id != "" {
		badShape := func(f contract.Finding) bool { return f.Kind == contract.ReqAuthShape }
		if id == e.Match.Op && slices.ContainsFunc(e.Findings, badShape) {
			headers = nil
		}
	}
	out := p.options.Credentials.foreign(e.Request, p.options.Folder.SignIn, headers)
	if e.Viewer != nil && len(e.Request.Body) > 0 && !slices.Contains(out, "body") { // compression can hide a token, and so can base64
		real := p.options.Credentials.lookout(p.options.Folder.SignIn)
		if seen, _ := e.Viewer.View(e.Match.Op, e.Request, nil); bodyHolds(seen, real) || slices.ContainsFunc(seen.Held, real) {
			out = append(out, "body")
		}
	}
	if e.Match.Status == codec.Scoped && isTokenCall(e.Match.Op, p.options.Folder.SignIn) {
		for _, at := range p.options.Credentials.foreignClient(e.Request) {
			if !slices.Contains(out, at) {
				out = append(out, at)
			}
		}
	}
	return out
}

// own tells whether a path is of the harness or the emulator's admin API, in whatever way it is written.
// What is no path, such as the * of OPTIONS, goes no further either.
func own(escapedPath string) bool {
	p, err := url.PathUnescape(escapedPath)
	if err != nil || !strings.HasPrefix(p, "/") {
		return true
	}
	first, _, _ := strings.Cut(strings.TrimPrefix(path.Clean("/"+p), "/"), "/")
	return strings.EqualFold(first, "_emu") || strings.EqualFold(first, "_harness")
}

// answer gives the client what the emulator said.
func answer(w http.ResponseWriter, r *http.Request, resp *codec.Response) {
	h := resp.Header.Clone()
	dropHopByHop(h)
	for name, values := range h {
		w.Header()[name] = values
	}
	w.WriteHeader(resp.Status)
	if len(resp.Trailer) > 0 && r.ProtoMajor == 1 {
		_ = http.NewResponseController(w).Flush() // or else a small answer gets a length, and no trailers after it
	}
	_, _ = io.Copy(w, bytes.NewReader(resp.Body))
	for name, values := range resp.Trailer {
		w.Header()[http.TrailerPrefix+name] = values
	}
}

// OtherContractError is an emulator that was built for another version of the contract.
type OtherContractError struct{ Emulator int }

func (e *OtherContractError) Error() string {
	return fmt.Sprintf("the emulator speaks contract %d and this harness contract %d: build both from one version", e.Emulator, contract.Version)
}

// Info asks the emulator what it is.
func (p *Proxy) Info(ctx context.Context) (*contract.Info, error) { return p.upstream.info(ctx) }

// Asker gives a function that asks the emulator at an address what it is, for whoever has no proxy yet.
func Asker(ctx context.Context, address string, allowPrivate bool) (func(context.Context) (*contract.Info, error), error) {
	u, err := newUpstream(ctx, address, allowPrivate, dialer())
	if err != nil {
		return nil, err
	}
	return u.info, nil
}

func dialer() dialFunc { return (&net.Dialer{Timeout: 10 * time.Second}).DialContext }

func (u *upstream) info(ctx context.Context) (*contract.Info, error) {
	resp, err := u.ask(ctx, http.MethodGet, contract.InfoPath, nil)
	if err != nil {
		return nil, err
	}
	var number struct{ Contract int }
	if resp.Status != http.StatusOK || json.Unmarshal(resp.Body, &number) != nil {
		return nil, fmt.Errorf("%s does not answer as an emulator: status %d", contract.InfoPath, resp.Status)
	}
	if number.Contract != contract.Version {
		return nil, &OtherContractError{number.Contract}
	}
	var info contract.Info
	if err := json.Unmarshal(resp.Body, &info); err != nil {
		return nil, fmt.Errorf("%s does not have its format", contract.InfoPath)
	}
	return &info, nil
}

// Load puts the emulator back into its baseline, and changes it by a scenario; nil changes nothing.
func (p *Proxy) Load(ctx context.Context, s *contract.Scenario) error {
	emulator := admin.Client{Send: func(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
		resp, err := p.upstream.ask(ctx, method, path, body)
		if err != nil {
			return 0, nil, err
		}
		return resp.Status, resp.Body, nil
	}}
	if err := emulator.Reset(ctx); err != nil || s == nil {
		return err
	}
	return emulator.Seed(ctx, s)
}

// NeverHit asks the emulator which of the faults that it has hit no call.
func (p *Proxy) NeverHit(ctx context.Context) ([]contract.Fault, error) {
	resp, err := p.upstream.ask(ctx, http.MethodGet, contract.FaultsPath, nil)
	if err != nil {
		return nil, err
	}
	if resp.Status != http.StatusOK {
		return nil, fmt.Errorf("%s answers with the status %d", contract.FaultsPath, resp.Status)
	}
	list, err := contract.ParsePlantedFaults("faults.json", resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%s does not have its format", contract.FaultsPath)
	}
	var out []contract.Fault
	for _, f := range list.Faults {
		if f.Hits == 0 {
			out = append(out, f.Fault)
		}
	}
	return out, nil
}

// SameContract tells how the emulator's contract files differ from the proxy's.
func (p *Proxy) SameContract(info *contract.Info) error {
	var differ []string
	if info.ScopeSHA256 != p.options.Folder.ScopeSHA256 && !p.options.OtherScope {
		differ = append(differ, contract.ScopeFile)
	}
	if info.LockSHA256 != p.options.Folder.LockSHA256 {
		differ = append(differ, contract.LockFile)
	}
	if len(differ) > 0 {
		return fmt.Errorf("the emulator has another %s", strings.Join(differ, " and another "))
	}
	return nil
}

// OtherEmulatorError is an emulator that did not make the credentials of this run.
type OtherEmulatorError struct{ Address string }

func (e *OtherEmulatorError) Error() string {
	return "the emulator at " + e.Address + " is not the one that wrote the file of --creds, so it would refuse every call: an older one is still on that port, or it was started again since. Stop it, start one, and use the file that this one writes"
}

// SameEmulator tells whether the emulator is the one that made the credentials.
func (p *Proxy) SameEmulator(info *contract.Info) error {
	if c := p.options.Credentials; c != nil && c.Instance != info.Instance {
		return &OtherEmulatorError{p.options.Upstream}
	}
	return nil
}

func (p *Proxy) serveReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	info, err := p.Info(ctx)
	if err == nil {
		err = cmp.Or(p.SameEmulator(info), p.SameContract(info))
	}
	state := map[string]string{"state": "ready"}
	status := http.StatusOK
	if err != nil {
		status, state = http.StatusServiceUnavailable, map[string]string{"state": "not-ready", "reason": err.Error()}
	}
	w.Header().Set("Content-Type", "application/json")
	if p.options.Run != "" {
		w.Header().Set(contract.RunHeader, p.options.Run)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(state)
}
