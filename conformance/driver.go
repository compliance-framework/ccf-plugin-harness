package conformance

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/bench"
	"github.com/compliance-framework/ccf-plugin-harness/internal/hostmap"
	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// driver has the emulator and the proxy of one run.
type driver[C any] struct {
	suite    Suite[C]
	files    []caseFile
	folder   *contract.Folder
	codecs   map[string]*openapi.Codec // by specification
	routes   hostmap.Map
	baseline *contract.Scenario

	dir   string
	level report.Level
	limit time.Duration // of a case
	*bench.Bench
	auth map[string]Auth

	used       map[string]map[string]bool // the parameters that each binding reads
	unmapped   map[string][]string
	undeclared map[string][]string
	untriedOps map[string]bool // whose cases have parameters that cannot be
}

// caseFile is cases.yaml, or one of cases/.
type caseFile struct {
	name string // empty for cases.yaml
	*contract.Cases
}

func (f caseFile) path() string {
	if f.name == "" {
		return "cases.yaml"
	}
	return "cases/" + f.name + ".yaml"
}

func newDriver[C any](ctx context.Context, s Suite[C], dir string, level report.Level) (*driver[C], error) {
	d := &driver[C]{suite: s, dir: dir, level: level, limit: caseTime, codecs: map[string]*openapi.Codec{}, auth: map[string]Auth{}, used: map[string]map[string]bool{}, unmapped: map[string][]string{}, undeclared: map[string][]string{}, untriedOps: map[string]bool{}}
	var err error
	if d.folder, err = contract.Open(s.Contract); err != nil {
		return nil, err
	}
	for id, spec := range d.folder.Specs {
		if spec.Format == contract.FormatOpenAPI {
			if d.codecs[id], err = openapi.New(d.folder, id); err != nil {
				return nil, err
			}
		}
	}
	if d.routes, err = hostmap.New(d.folder); err != nil {
		return nil, err
	}
	if d.files, err = readCases(s.Cases); err != nil {
		return nil, err
	}
	if err := d.checkParams(); err != nil {
		return nil, err
	}
	const name = "scenarios/" + kit.Baseline + ".yaml"
	data, err := fs.ReadFile(s.Contract, name)
	if err != nil {
		return nil, err
	}
	if d.baseline, err = contract.ParseScenario(name, data); err != nil {
		return nil, err
	}
	err = d.start(ctx)
	if err == nil {
		// A client that a binding makes by itself, past the endpoint's transport, ends in the trap.
		err = d.Enclose()
	}
	if err != nil {
		if d.Bench != nil {
			err = errors.Join(err, d.Stop())
		}
		return nil, err
	}
	return d, nil
}

// checkParams wants the parameters of every operation that cannot be called without any.
func (d *driver[C]) checkParams() error {
	for _, file := range d.files {
		var missing []contract.Problem
		for _, op := range d.folder.Scope.Operations {
			written, there := file.Operations[op.ID]
			if c := d.codecs[op.Spec]; there && written.Params == nil && c != nil && c.Needs(op.ID) {
				missing = append(missing, contract.Problem{At: "operations." + op.ID + ".params", Message: "is missing"})
			}
		}
		if len(missing) > 0 {
			return &contract.InvalidError{File: file.path(), Problems: missing}
		}
	}
	return nil
}

func readCases(fsys fs.FS) ([]caseFile, error) {
	names, err := fs.Glob(fsys, "cases/*.yaml")
	if err != nil {
		return nil, err
	}
	var out []caseFile
	for _, name := range append([]string{"cases.yaml"}, names...) {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		cases, err := contract.ParseCases(name, data)
		if err != nil {
			return nil, err
		}
		short := ""
		if name != "cases.yaml" {
			short = strings.TrimSuffix(filepath.Base(name), ".yaml")
		}
		out = append(out, caseFile{short, cases})
	}
	return out, nil
}

func (d *driver[C]) start(ctx context.Context) error {
	var err error
	if d.Bench, err = bench.Start(ctx, bench.Options{Contract: d.suite.Contract, Register: d.suite.Register, Reports: d.dir, Planned: d.planned, Cases: true, Level: d.level}); err != nil {
		return err
	}
	key, err := os.ReadFile(d.Creds.KeyFile)
	if err != nil {
		return err
	}
	for _, kind := range d.kinds() {
		switch kind {
		case contract.AuthPAT:
			d.auth[kind] = Auth{Kind: kind, Token: d.Creds.Token}
		case contract.AuthBearer:
			d.auth[kind] = Auth{Kind: kind, Token: d.Creds.Bearer}
		case contract.AuthGitHubApp:
			d.auth[kind] = Auth{Kind: kind, App: App{ID: d.Creds.App.ID, InstallationID: d.Creds.App.InstallationID, Key: key}}
		case contract.AuthBasic:
			d.auth[kind] = Auth{Kind: kind, User: d.Creds.Basic.User, Password: d.Creds.Basic.Password}
		case contract.AuthAPIKey:
			d.auth[kind] = Auth{Kind: kind, Keys: d.Creds.Keys, Params: d.Creds.Params}
		case contract.AuthOAuth2:
			d.auth[kind] = Auth{Kind: kind, ClientID: d.Creds.OAuth2.ClientID, ClientSecret: d.Creds.OAuth2.ClientSecret, TokenURL: d.Proxy.URL() + d.folder.SignIn.Token.Path}
		default:
			return fmt.Errorf("the driver has no credential of the kind %s", kind)
		}
	}
	if slices.ContainsFunc(d.folder.Scope.Operations, func(op contract.ScopeOperation) bool {
		return slices.ContainsFunc(d.folder.SignIn.Ways(op.ID), func(way contract.Way) bool { return len(way.Keys) > 0 && (way.Token || way.Basic) })
	}) {
		alone := maps.Clone(d.auth)
		for _, kind := range d.kinds() {
			for _, other := range d.kinds() {
				d.auth[kind] = d.auth[kind].and(alone[other])
			}
		}
	}
	return nil
}

// wayOf is the way to sign in to an operation that a kind of auth belongs to.
func (d *driver[C]) wayOf(op, kind string) contract.Way {
	for _, way := range d.folder.SignIn.Ways(op) {
		if kind == contract.AuthAPIKey && len(way.Keys) > 0 || kind == contract.AuthBasic && way.Basic || kind != contract.AuthAPIKey && kind != contract.AuthBasic && way.Token {
			return way
		}
	}
	return contract.Way{Token: true}
}

func (d *driver[C]) pagingOf(op contract.ScopeOperation) openapi.Paging {
	if c := d.codecs[op.Spec]; c != nil {
		return c.Paging(op.ID)
	}
	return openapi.Paging{}
}

// exchange is one call as the client's side has it. The transcript has no whole bodies.
type exchange struct {
	status int
	query  url.Values // that was sent
	header http.Header
	body   []byte
	sent   *http.Request
	link   bool // it went to a link that an answer had
}

// transport is what one case sends its requests through.
type transport struct {
	next      http.RoundTripper
	id        string            // of the case
	bad       bool              // with a credential that the emulator did not make
	keys      map[string]string // what stands before the key, by header
	keyIsUser bool              // of Basic
	badSecret bool              // of a client that gets a token for it
	tokenURL  string            // where it does; empty: nowhere

	mu    sync.Mutex
	calls []exchange
	token string // of the App, for calls without a client library
}

func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set(contract.CaseHeader, t.id)
	const bad = contract.TokenPrefix + "bad_conformance"
	if forToken := t.tokenURL != "" && r.Method == http.MethodPost && strings.Split(r.URL.String(), "?")[0] == t.tokenURL; forToken && t.badSecret {
		if err := spoilClient(r, bad); err != nil {
			return nil, err
		}
	} else if t.bad && !forToken {
		t.spoil(r, bad)
	}
	resp, err := t.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	t.mu.Lock()
	defer t.mu.Unlock()
	t.calls = append(t.calls, exchange{resp.StatusCode, r.URL.Query(), resp.Header, body, r, r.Context().Value(asLink{}) != nil})
	return resp, nil
}

// spoil puts another credential in the place of the emulator's. The App's own JWT stays as it is: only the token
// that it gets for it is spoiled.
func (t *transport) spoil(r *http.Request, bad string) {
	user, password, isBasic := r.BasicAuth()
	if _, token, _ := strings.Cut(r.Header.Get("Authorization"), " "); strings.HasPrefix(token, contract.TokenPrefix) {
		r.Header.Set("Authorization", "Bearer "+bad)
	} else if isBasic && t.keyIsUser {
		r.SetBasicAuth(bad, password)
	} else if isBasic {
		r.SetBasicAuth(user, bad)
	}
	for name, before := range t.keys {
		if param, inQuery := contract.KeyParam(name); inQuery {
			if query := r.URL.Query(); query.Has(param) {
				query.Set(param, bad)
				r.URL.RawQuery = query.Encode()
			}
		} else if r.Header.Get(name) != "" {
			r.Header.Set(name, before+bad)
		}
	}
}

func (t *transport) seen() []exchange {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.calls)
}

// statusError is the error of a call without a client library.
type statusError int

func (e statusError) Error() string { return fmt.Sprintf("the answer has the status %d", int(e)) }

// raw makes a call of an operation without a client library, with the credential of the case.
func (d *driver[C]) raw(ctx context.Context, t *transport, auth Auth, op contract.ScopeOperation, params map[string]any) (Output, error) {
	if auth.App.ID != 0 && auth.Token == "" && d.wayOf(op.ID, auth.Kind).Token {
		token, err := d.appToken(ctx, t, auth.App)
		if err != nil {
			return Output{}, whyNot{"the App gets no token", err}
		}
		auth.Token = token
	}
	if auth.ClientID != "" && auth.Token == "" && d.wayOf(op.ID, auth.Kind).Token {
		token, err := d.clientToken(ctx, t, auth)
		if err != nil {
			return Output{}, whyNot{"the client gets no token", err}
		}
		auth.Token = token
	}
	resp, err := d.send(ctx, t, auth, op, params)
	if err != nil {
		return Output{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return Output{}, err
	}
	place := ""
	if expect := d.files[0].Operations[op.ID].Expect; expect != nil {
		place = expect.At
	}
	return Output{Next: nextOf(op.Pagination, d.codecs[op.Spec].Paging(op.ID), place, resp.Header, body, params)}, nil
}

// open calls an address as it stands, as a client does that called first: with the same headers, and with the key in the
// query where the vendor has it there.
func (d *driver[C]) open(ctx context.Context, t *transport, first *http.Request, address *url.URL) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), http.NoBody)
	if err != nil {
		return err
	}
	req.Header = first.Header.Clone()
	had, query := first.URL.Query(), req.URL.Query()
	for name := range d.folder.SignIn.Keys {
		if param, inQuery := contract.KeyParam(name); inQuery && had.Has(param) && !query.Has(param) {
			query.Set(param, had.Get(param))
			req.URL.RawQuery = query.Encode()
		}
	}
	resp, err := t.RoundTrip(req)
	if err != nil {
		return err
	}
	if err := resp.Body.Close(); err != nil {
		return err
	}
	if resp.StatusCode >= http.StatusBadRequest {
		return statusError(resp.StatusCode)
	}
	return nil
}

// appToken makes the token exchange of an App, once for each case.
func (d *driver[C]) appToken(ctx context.Context, t *transport, app App) (string, error) {
	t.mu.Lock()
	token := t.token
	t.mu.Unlock()
	if token != "" {
		return token, nil
	}
	op, there := d.folder.Scope.Operation(d.folder.Scope.Requests.TokenExchange[contract.AuthGitHubApp])
	c := d.codecs[op.Spec]
	if !there || c == nil {
		return "", ownError("the scope has no operation for its token exchange")
	}
	block, _ := pem.Decode(app.Key)
	if block == nil {
		return "", ownError("its key cannot be read")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return "", ownError("its key cannot be read")
	}
	signed, err := jwt.Sign(key, app.ID, time.Now())
	if err != nil {
		return "", err
	}
	params := map[string]any{}
	for _, p := range c.Params(op.ID) {
		if p.Required {
			params[p.Name] = app.InstallationID
		}
	}
	resp, err := d.send(ctx, t, Auth{Token: signed}, op, params)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct{ Token string }
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body.Token == "" {
		return "", ownError("the answer has none")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.token = body.Token
	return body.Token, nil
}

// send builds a request and sends it. An answer from 400 on is an error.
func (d *driver[C]) send(ctx context.Context, t *transport, auth Auth, op contract.ScopeOperation, params map[string]any) (*http.Response, error) {
	c := d.codecs[op.Spec]
	if c == nil {
		return nil, fmt.Errorf("%s has no OpenAPI specification, so it needs a binding with a client", op.ID)
	}
	built, err := c.Build(op.ID, params)
	if err != nil {
		return nil, err
	}
	address := d.Proxy.URL()
	for _, r := range d.folder.Config.Routes {
		if r.Spec == op.Spec {
			address += hostmap.Route{Route: r}.Before("")
			break
		}
	}
	req, err := http.NewRequestWithContext(ctx, built.Method, address+built.Path, bytes.NewReader(built.Body))
	if err != nil {
		return nil, err
	}
	req.URL.RawQuery, req.Header = built.RawQuery, built.Header
	way := contract.Way{Token: true} // of the token exchange, which has no kind
	if auth.Kind != "" {
		way = d.wayOf(op.ID, auth.Kind)
	}
	if way.Basic {
		req.SetBasicAuth(auth.User, auth.Password)
	}
	if way.Token && auth.Token != "" {
		req.Header.Set("Authorization", "Bearer "+auth.Token)
	}
	for _, name := range way.Keys {
		if param, inQuery := contract.KeyParam(name); inQuery {
			query := req.URL.Query()
			query.Set(param, auth.Params[param])
			req.URL.RawQuery = query.Encode()
			continue
		}
		req.Header.Set(name, d.folder.SignIn.Keys[name]+auth.Keys[name])
	}
	resp, err := t.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= http.StatusBadRequest {
		return nil, statusError(resp.StatusCode)
	}
	return resp, nil
}

// nextInLink reads the number or the cursor of the next page from a Link header.
func nextInLink(header, param string) string {
	for link := range strings.SplitSeq(header, ",") {
		target, isNext := strings.CutSuffix(strings.TrimSpace(link), `>; rel="next"`)
		if u, err := url.Parse(strings.TrimPrefix(target, "<")); isNext && err == nil {
			return u.Query().Get(param)
		}
	}
	return ""
}
