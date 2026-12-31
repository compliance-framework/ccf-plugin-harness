package kit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/graphql"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/hostmap"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
	"github.com/compliance-framework/ccf-plugin-harness/internal/sigv4"
	"github.com/compliance-framework/ccf-plugin-harness/kit/auth"
	"github.com/compliance-framework/ccf-plugin-harness/kit/page"
	"github.com/compliance-framework/ccf-plugin-harness/kit/ratelimit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

const maxBody = 10 << 20

// Server is an emulator: the kit with the handlers that were registered.
type Server struct {
	world    *world
	handlers map[string]Handler
	fields   map[string]Resolver // by coordinate
	log      func(string)
	level    report.Level
	now      func() time.Time
	scenario string     // the one to start with
	clock    *time.Time // stands in the place of every scenario's
	issuer   *auth.Issuer
	exchange string // the operation that gives an App its token; empty when the scope has none
	cursors  *page.Cursors
	budgets  ratelimit.Budgets
	faults   faults
	creds    string // where the credentials are written; empty: nowhere

	mu     sync.Mutex // one request after the other changes the state
	loaded *loaded
}

// Option changes how a server starts.
type Option func(*Server)

// WithScenario starts with another scenario of the folder than the baseline.
func WithScenario(name string) Option { return func(s *Server) { s.scenario = name } }

// WithClock sets the clock of objects, whatever a scenario says.
func WithClock(t time.Time) Option { return func(s *Server) { s.clock = &t } }

// WithLog gets the lines of the emulator's log. The error of a handler can hold a part of a request, so what it says is
// in a line only at the level debug, and there without what has the shape of a credential.
func WithLog(log func(string)) Option {
	return func(s *Server) {
		s.log = func(line string) { log(report.Mask(said.Show(line, s.level == report.Debug))) }
	}
}

// WithLogLevel says how much the log holds.
func WithLogLevel(level report.Level) Option { return func(s *Server) { s.level = level } }

// WithCredsFile writes the credentials to a file when the emulator starts, and again when a scenario
// brings others.
func WithCredsFile(name string) Option { return func(s *Server) { s.creds = name } }

// New makes an emulator from its contract files, with the baseline in its store and no handler but the
// one of the token exchange.
func New(contractFiles fs.FS, options ...Option) (*Server, error) {
	w, err := openWorld(contractFiles)
	if err != nil {
		return nil, err
	}
	if err := w.folder.ToWrite(); err != nil {
		return nil, err
	}
	s := &Server{world: w, handlers: map[string]Handler{}, fields: map[string]Resolver{}, log: func(string) {}, now: time.Now, scenario: Baseline, cursors: page.NewCursors()}
	for _, o := range options {
		o(s)
	}
	for _, note := range w.notes {
		s.log(note)
	}
	if s.issuer, err = auth.NewIssuer(w.folder.SignIn); err != nil {
		return nil, err
	}
	if s.exchange = w.folder.Scope.Requests.TokenExchange[contract.AuthGitHubApp]; s.exchange != "" {
		s.handlers[s.exchange] = s.exchangeToken
	}
	if token := w.folder.SignIn.Token; token != nil {
		s.handlers[token.Op] = noHandler // giveToken answers it, before anybody looks for one
	}
	if call := w.folder.SignIn.JWT; call != nil && call.Op != "" {
		s.handlers[call.Op] = noHandler // and giveTokenForJWT this one
	}
	if err := s.reset(s.scenario, false); err != nil {
		return s, err
	}
	for _, note := range s.loaded.notes {
		s.log(note)
	}
	return s, nil
}

// Creds lists the credentials that the emulator takes.
func (s *Server) Creds() contract.Creds { return s.issuer.Creds() }

// reset starts again from a scenario.
func (s *Server) reset(name string, split bool) error {
	l, err := s.world.load(name, s.now())
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("the emulator has no such scenario: %w. Its scenarios are built into it, so build it again after you write one", err)
	}
	if err != nil {
		return err
	}
	if s.clock != nil {
		l.clock = *s.clock
	}
	l.begin, l.split = l.clock, split
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loaded = l
	s.issuer.Forget()
	s.budgets.Clear()
	s.faults.set(l.faults)
	return s.setActors(l.actors)
}

func (s *Server) setActors(actors []contract.ScenarioActor) error {
	s.issuer.SetActors(actors)
	if s.creds == "" {
		return nil
	}
	if err := s.issuer.Write(s.creds); err != nil {
		return fmt.Errorf("the credentials cannot be written: %v", err) //nolint:errorlint // no scenario is missing
	}
	return nil
}

// exchangeToken gives an App a token for its installation. The permissions in the answer are always the same,
// and nothing looks at them: what a token may do comes from the scenario's actors.
func (s *Server) exchangeToken(r *Request) (*Response, error) {
	installation := ""
	for _, value := range r.Path { // the path has the one parameter
		installation = value
	}
	token, _, ok := s.issuer.Issue(installation, s.loaded.tokenTime(r.Clock.Wire))
	if !ok {
		return nil, NotFound()
	}
	expires := r.Clock.Wire.Add(auth.TokenLife) // as the client's clock has it
	return JSON(http.StatusCreated, map[string]any{
		"token": token, "expires_at": expires.UTC().Format(time.RFC3339), "repository_selection": "all",
		"permissions": map[string]any{"contents": "read", "members": "read", "metadata": "read"},
	}), nil
}

// authenticate finds who a request comes from.
func (s *Server) authenticate(c *call) error {
	var err error
	if aws := c.aws(); aws != nil && s.world.folder.SignIn.Has(contract.AuthSigV4) {
		return s.authenticateSigned(c, aws)
	}
	if c.Op != "" && c.Op == s.exchange {
		err = s.issuer.AuthenticateApp(c.Header, s.now())
	} else {
		s.mu.Lock()
		now := s.loaded.tokenTime(s.now())
		s.mu.Unlock()
		c.Actor, err = s.issuer.Authenticate(codec.WithParams(c.Header, c.raw.RawQuery, s.world.folder.SignIn), c.Op, now)
	}
	if err != nil {
		return Status(http.StatusUnauthorized, err.Error())
	}
	return nil
}

// credential is what a client's budget goes by: the value in Authorization, and every key.
func (s *Server) credential(h http.Header) string {
	scheme, out := codec.Authorization(h)
	if scheme == sigv4.Scheme { // the rest of it is another one in each request
		out = sigv4.KeyID(out)
	}
	for _, name := range s.world.folder.SignIn.KeyNames() {
		out += "\n" + h.Get(name)
	}
	return out
}

// Handle registers the handler of an operation. It panics on one that is not in the scope or has a
// handler already, because both are mistakes in the emulator's code.
//
// The handler of a GraphQL operation answers whole documents, in the place of the resolvers that Field takes. The
// document is in Body.
func (s *Server) Handle(id string, h Handler) {
	if _, ok := s.world.folder.Scope.Operation(id); !ok {
		panic("kit: " + id + " is not in the scope")
	}
	if s.handlers[id] != nil {
		panic("kit: " + id + " has a handler already")
	}
	if s.fields[id] != nil {
		panic("kit: " + id + " has a resolver already")
	}
	s.handlers[id] = h
}

// Handler serves the vendor's API, and the admin API below /_emu/.
func (s *Server) Handler() http.Handler {
	admin := s.admin()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/_emu/") {
			admin.ServeHTTP(w, r)
			return
		}
		s.serve(w, r)
	})
}

// specification is what the server asks of a codec beside the checks.
type specification interface {
	codec.Codec
	Declares(id string, status int) bool
	ErrorForm(id string, status int, body any, more map[string]any) (mediaType string, out any)
	DeclaresField(op string, status int, at string) bool
}

// call is a request on its way through the server.
type call struct {
	*Request
	match    codec.Match
	limit    *ratelimit.State // what the answer says of the credential's budget; nil without a credential
	spec     specification    // nil when no specification answers for the address
	specID   string           // of the route
	raw      *codec.Request
	messages messenger      // nil for a specification whose messages are what is sent
	graph    *graphql.Codec // nil when the address is none of GraphQL
	selector codec.Selector // nil when no specification answers for the address
	due      []*planted     // the faults that can hit it
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	c, err := s.read(w, r)
	var resp *Response
	if err == nil {
		resp, err = s.answer(r.Context(), c)
	}
	if err != nil {
		resp = s.vendorError(c, err)
	}
	if !c.isMessage() {
		s.limitHeaders(resp.Header, c.limit)
	}
	write(w, resp)
}

// read finds the operation of a request.
func (s *Server) read(w http.ResponseWriter, r *http.Request) (*call, error) {
	base, route, path := s.locate(r)
	c := &call{
		Request: &Request{Query: r.URL.Query(), Header: r.Header, server: s, base: base, path: path},
		raw:     &codec.Request{Method: r.Method, Base: base, Path: path, RawQuery: r.URL.RawQuery, Header: r.Header},
	}
	if c.unread(route) {
		return c, nil
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		return c, Status(http.StatusRequestEntityTooLarge, "The request is too large")
	}
	c.raw.Body = body
	if route == nil {
		return c, nil
	}
	c.specID = route.Spec
	c.match = route.Codec.Identify(c.raw)
	c.spec, _ = route.Codec.(specification)
	c.Op, c.Path = c.match.Op, c.match.Params
	c.graph, _ = route.Codec.(*graphql.Codec)
	c.selector, _ = route.Codec.(codec.Selector)
	c.operation, _ = s.world.folder.Scope.Operation(c.operations()[0])
	if p, ok := route.Codec.(pager); ok {
		c.paging = p.Paging(c.Op)
	}
	if c.messages, _ = route.Codec.(messenger); c.messages != nil {
		body = c.open()
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if dec.Decode(&c.Body) != nil {
		c.Body = nil // a body that is no object stays out of the handler's hands
	}
	return c, nil
}

// operations are those of the call. One document of GraphQL can have several.
func (c *call) operations() []string {
	if c.graph != nil {
		return graphql.Operations(c.Op)
	}
	return []string{c.Op}
}

// locate finds the vendor's address of a request. Behind the proxy the headers say what the client used.
func (s *Server) locate(r *http.Request) (base string, route *hostmap.Route, path string) {
	u := url.URL{Scheme: "http", Host: r.Host}
	if host := r.Header.Get("X-Forwarded-Host"); host != "" {
		u.Host = host
		if r.Header.Get("X-Forwarded-Proto") == "https" {
			u.Scheme = "https"
		}
	}
	prefix := r.Header.Get("X-Forwarded-Prefix")
	host := ""
	if s.world.routes.Mapped(u.Host) {
		host = u.Host // the client knows only the vendor's address, and the proxy is in forward mode
	}
	route, path = s.world.routes.FindCall(host, r.Method, prefix+r.URL.EscapedPath())
	if route != nil {
		prefix = route.Before(host)
	}
	return u.String() + prefix, route, path
}

// answer takes a request through the steps that every operation has, and then to its handler.
func (s *Server) answer(ctx context.Context, c *call) (*Response, error) {
	if c.match.Status == codec.Scoped { // of nothing else a scenario can speak
		c.due = s.faults.due(c.fits)
	}
	if resp := s.early(ctx, c); resp != nil {
		return resp, nil
	}
	if token := s.world.folder.SignIn.Token; token != nil && c.match.Status == codec.Scoped && c.Op == token.Op {
		if resp := s.late(c); resp != nil {
			return resp, nil
		}
		return s.giveToken(c, token)
	}
	if call := s.world.folder.SignIn.JWT; call != nil && c.match.Status == codec.Scoped && c.Op == call.Op {
		if resp := s.late(c); resp != nil {
			return resp, nil
		}
		return s.giveTokenForJWT(c, call)
	}
	if err := s.authenticate(c); err != nil {
		return nil, err
	}
	budget := s.budgets.Use(s.credential(codec.WithParams(c.Header, c.raw.RawQuery, s.world.folder.SignIn)), s.now())
	c.limit = &budget
	if resp := s.late(c); resp != nil {
		return resp, nil
	}
	if c.graph != nil {
		return s.graphql(c, c.graph)
	}
	if c.match.Status == codec.Unknown {
		return nil, NotFound()
	}
	h := s.handlers[c.Op]
	if h == nil {
		return s.gap(c), nil
	}
	if err := unusable(c); err != nil {
		return nil, err
	}
	return s.changing(c, func(r *Request) (*Response, error) { return s.run(h, r) })
}

// changing gives a request the store, and keeps what it changed when it ends without an error.
func (s *Server) changing(c *call, do Handler) (*Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.Store = s.world.store.begin(s.loaded.state)
	c.Clock = Clock{Data: s.loaded.clock, Wire: s.now()}
	resp, err := do(c.Request)
	if err != nil {
		return nil, err
	}
	s.loaded.state = c.Store.state
	if c.split {
		resp.Header.Set(contract.SplitHeader, "true")
	}
	return resp, nil
}

// errBroken is a fault of the emulator itself. Its text is the value of ErrorHeader.
type errBroken string

func (e errBroken) Error() string { return string(e) }

// run calls a handler. When the emulator is broken it says why, and in which line.
func (s *Server) run(h Handler, r *Request) (resp *Response, err error) {
	defer func() {
		if p := recover(); p != nil {
			place := placeOfPanic(h)
			s.log(fmt.Sprintf("the handler of %s panics at %s: %s\n%s", r.Op, place, said.Value(p), debug.Stack()))
			resp, err = nil, errBroken("panic")+at(place)
		}
	}()
	resp, err = s.tried(h, r)
	if broken, ok := errors.AsType[errBroken](err); ok {
		whole := broken + at(placeOf(h))
		if unfit, ok := errors.AsType[*notSealed](err); ok {
			whole += unfit.field()
		}
		err = whole
	}
	return resp, err
}

func (s *Server) tried(h Handler, r *Request) (*Response, error) {
	resp, err := h(r)
	switch e := asStatus(err); {
	case err != nil && e == nil:
		why := said.Error(err)
		if own, ok := errors.AsType[misuse](err); ok {
			why = own.Error()
		}
		s.log(fmt.Sprintf("the handler of %s, at %s, fails: %s", r.Op, placeOf(h), why))
		return nil, errBroken("error")
	case err == nil && resp == nil:
		s.log(fmt.Sprintf("the handler of %s, at %s, gives no answer", r.Op, placeOf(h)))
		return nil, errBroken("no-answer")
	case err != nil && e.members != nil && (r.message == nil || r.message.aws() == nil):
		s.log(fmt.Sprintf("the handler of %s, at %s, gives an error with members, which only AWS has", r.Op, placeOf(h)))
		return nil, errBroken("members")
	case err != nil && e.code != "" && r.message == nil && s.world.hides(r.operation, e.status, e.code) != "":
		s.log(fmt.Sprintf("the handler of %s, at %s, gives an error with a code that no client would see: %s", r.Op, placeOf(h), s.world.hides(r.operation, e.status, e.code)))
		return nil, errBroken("code")
	case err != nil && isFinal(e.status):
		if r.message == nil || len(e.details) == 0 && r.message.aws() == nil {
			return nil, err
		}
		_, wrong := r.message.sealError(e)
		if wrong == nil {
			return nil, err
		}
		err = wrong
	case err == nil && isFinal(resp.Status):
		finish := finished
		if r.message != nil {
			finish = r.message.sealed
		}
		if resp, err = finish(resp); err == nil {
			return resp, nil
		}
	default:
		err = errBroken("status")
	}
	s.log(fmt.Sprintf("the handler of %s, at %s, gives an answer that cannot be sent: %v", r.Op, placeOf(h), err))
	return nil, err
}

// isFinal tells whether a status can end a request.
func isFinal(status int) bool { return status >= 200 && status <= 599 }

// finished is a copy of an answer with its body as it is sent, and without the headers that are the kit's to
// say.
func finished(resp *Response) (*Response, error) {
	out := &Response{Status: resp.Status, Header: http.Header{}, Body: resp.Body}
	for _, name := range slices.Sorted(maps.Keys(resp.Header)) { // in whatever letters
		canonical := http.CanonicalHeaderKey(name)
		if !slices.Contains(contract.EmulatorHeaders(), canonical) {
			out.Header[canonical] = append(out.Header[canonical], resp.Header[name]...)
		}
	}
	if out.Body == nil {
		return out, nil
	}
	if slices.Contains([]int{http.StatusNoContent, http.StatusResetContent, http.StatusNotModified}, out.Status) { // which have no body
		return nil, errBroken("status")
	}
	contentType := out.Header.Get("Content-Type")
	if data, ok := out.Body.(raw); ok {
		if out.data = data; contentType == "" {
			return nil, errBroken("raw-body")
		}
		return out, nil
	}
	if isText(out.Body) || contentType != "" && !codec.IsJSON(contentType) {
		return nil, errBroken("raw-body")
	}
	if contentType == "" {
		out.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out.Body); err != nil {
		return nil, errBroken("no-json")
	}
	out.data = body.Bytes()
	return out, nil
}

// isText tells of text and bytes, which JSON would put in quotes or in base64.
func isText(body any) bool {
	if _, ok := body.(json.Marshaler); ok {
		return false
	}
	t := reflect.TypeOf(body)
	return t.Kind() == reflect.String || t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8
}

// unusable refuses a request whose parameters or body break the specification, so that a handler never
// sees one. All other checks are the proxy's.
func unusable(c *call) error {
	if c.messages != nil {
		return c.badMessage()
	}
	for _, f := range c.spec.CheckRequest(c.raw, c.match) {
		switch f.Kind {
		case contract.ReqParamInvalid, contract.ReqParamMissing, contract.ReqHeaderMissing, contract.ReqBodyInvalid:
			_, field, _ := strings.Cut(strings.TrimPrefix(f.At, "/"), "/")
			if field == "" {
				field = strings.TrimPrefix(f.At, "/")
			}
			return Unprocessable(field, "invalid")
		}
	}
	return nil
}

// gap says that there is no handler. It is a 501 and not a 404, because clients take a 404 for an answer.
func (s *Server) gap(c *call) *Response {
	resp := s.vendorError(c, Status(http.StatusNotImplemented, "Not Implemented"))
	resp.Header.Set(contract.GapHeader, contract.Gap{Op: c.Op, Fields: c.match.Fields}.Header())
	return resp
}

// vendorError writes an error in the form of the vendor's.
func (s *Server) vendorError(c *call, err error) *Response {
	if c.isMessage() {
		return s.messageError(c, err)
	}
	resp := &Response{Header: http.Header{}}
	e := asStatus(err)
	if broken, ok := errors.AsType[errBroken](err); ok || e == nil {
		resp.Header.Set(contract.ErrorHeader, string(broken))
		e = &statusError{status: http.StatusInternalServerError, message: "Server Error"}
	}
	if known := c.spec != nil && c.match.Status == codec.Scoped; known && e.wrong && c.spec.Declares(c.Op, http.StatusBadRequest) && !c.spec.Declares(c.Op, e.status) {
		e.status = http.StatusBadRequest // the error is of this call only
	}
	docs := e.docsURL
	if docs == "" {
		docs = c.operation.Docs
	}
	var body any = map[string]any{}
	if data, err := s.world.folder.Config.ErrorBody(c.specID, e.status, e.code, e.message, docs); err == nil {
		_ = json.Unmarshal(data, &body) // Body writes JSON
	}
	resp.Status = e.status
	mediaType := "application/json"
	if c.spec != nil && c.match.Status == codec.Scoped {
		mediaType, body = c.spec.ErrorForm(c.Op, e.status, body, e.more)
	}
	switch {
	case mediaType == "": // the specification has no content for it
		return resp
	case body == nil:
		resp.data = []byte(e.message)
	default:
		resp.data, _ = json.Marshal(body) // it came from JSON
	}
	if mediaType == "application/json" {
		mediaType += "; charset=utf-8"
	}
	resp.Header.Set("Content-Type", mediaType)
	return resp
}

// write sends an answer.
func write(w http.ResponseWriter, resp *Response) {
	maps.Copy(w.Header(), resp.Header)
	for _, name := range slices.Sorted(maps.Keys(resp.trailer)) {
		w.Header().Add("Trailer", name) // Go drops one that it was not told of before the body
	}
	w.WriteHeader(resp.Status)
	_, _ = w.Write(resp.data)
	maps.Copy(w.Header(), resp.trailer)
}

// missing lists the scoped operations that have no handler.
func (s *Server) missing() (handlers, missing []string) {
	handlers, missing = []string{}, []string{}
	for _, op := range s.world.folder.Scope.Operations {
		if s.answers(op.ID) {
			handlers = append(handlers, op.ID)
		} else {
			missing = append(missing, op.ID)
		}
	}
	slices.Sort(handlers)
	slices.Sort(missing)
	return handlers, missing
}
