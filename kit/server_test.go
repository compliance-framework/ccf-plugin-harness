package kit

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// knownToken is what send presents. Every test server takes it.
var knownToken string

func newServer(t *testing.T, files map[string]string, options ...Option) *Server {
	t.Helper()
	s, err := New(contractWith(t, files), append([]Option{WithLog(func(line string) { t.Log(line) })}, options...)...)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return wire }
	knownToken = s.Creds().Token
	return s
}

// getOrg is the plainest handler.
func getOrg(r *Request) (*Response, error) {
	org, ok := r.Store.Get("organization", r.Path["org"])
	if !ok {
		return nil, NotFound()
	}
	return JSON(200, r.Store.Public("organization", org)), nil
}

// send makes one call, "METHOD /path", with headers such as "Name: value".
func send(t *testing.T, h http.Handler, line, body string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	method, target, _ := strings.Cut(line, " ")
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host = "127.0.0.1:18090"
	r.Header.Set("Authorization", "Bearer "+knownToken)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, line := range headers {
		name, value, _ := strings.Cut(line, ": ")
		if r.Header.Set(name, value); name == "Host" {
			r.Host = value
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func decode(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %s: %v", w.Code, w.Body, err)
	}
	return out
}

type panics struct{}

func (panics) MarshalJSON() ([]byte, error) { panic("secret of the handler") }

func TestServe(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("orgs/get", getOrg)
	s.Handle("orgs/list-members", func(r *Request) (*Response, error) {
		switch r.Path["org"] {
		case "panic":
			panic("secret of the handler")
		case "error":
			return nil, errors.New("secret of the handler")
		case "nothing":
			return nil, nil
		case "no-json":
			return JSON(200, func() {}), nil
		case "no-status":
			return &Response{Body: map[string]any{}}, nil
		case "status-99":
			return nil, Status(99, "x")
		case "status-600":
			return JSON(600, nil), nil
		case "body-of-204":
			return JSON(204, map[string]any{}), nil
		case "text":
			return JSON(200, "secret"), nil
		case "bytes":
			return JSON(200, []byte("secret")), nil
		case "text-type":
			return &Response{Status: 200, Header: http.Header{"content-type": {"text/plain"}}, Body: map[string]any{"secret": 1}}, nil
		case "raw-without-type":
			return Raw(200, "", []byte("secret")), nil
		case "marshal-panics":
			return JSON(200, panics{}), nil
		case "busy":
			return nil, Status(409, "Busy")
		}
		return nil, Unprocessable("role", "invalid")
	})
	h := s.Handler()
	for _, tc := range []struct {
		line    string
		status  int
		message string // of the vendor's error
		header  string // "name: value" that has to be there
	}{
		{"GET /orgs/example-org", 200, "", "Content-Type: application/json; charset=utf-8"},
		{"GET /orgs/none", 404, "Not Found", "Content-Type: application/json; charset=utf-8"},
		{"GET /orgs/example-org/teams", 501, "Not Implemented", "X-Emulator-Gap: not-implemented; op=teams/list"},
		{"GET /orgs/example-org/hooks", 501, "Not Implemented", "X-Emulator-Gap: not-implemented; op=orgs/list-webhooks"},
		{"GET /orgs/example-org/sso", 404, "Not Found", ""},
		{"GET /orgs/a/members?role=owner", 422, "Validation Failed", ""},
		{"GET /orgs/a/members?per_page=x", 422, "Validation Failed", ""},
		{"GET /orgs/a/members", 422, "Validation Failed", ""},
		{"GET /orgs/busy/members", 409, "Busy", ""},
		{"GET /orgs/panic/members", 500, "Server Error", "X-Emulator-Error: panic"},
		{"GET /orgs/error/members", 500, "Server Error", "X-Emulator-Error: error"},
		{"GET /orgs/nothing/members", 500, "Server Error", "X-Emulator-Error: no-answer"},
		{"GET /orgs/no-json/members", 500, "Server Error", "X-Emulator-Error: no-json"},
		{"GET /orgs/no-status/members", 500, "Server Error", "X-Emulator-Error: status"},
		{"GET /orgs/status-99/members", 500, "Server Error", "X-Emulator-Error: status"},
		{"GET /orgs/status-600/members", 500, "Server Error", "X-Emulator-Error: status"},
		{"GET /orgs/body-of-204/members", 500, "Server Error", "X-Emulator-Error: status"},
		{"GET /orgs/text/members", 500, "Server Error", "X-Emulator-Error: raw-body"},
		{"GET /orgs/bytes/members", 500, "Server Error", "X-Emulator-Error: raw-body"},
		{"GET /orgs/text-type/members", 500, "Server Error", "X-Emulator-Error: raw-body"},
		{"GET /orgs/raw-without-type/members", 500, "Server Error", "X-Emulator-Error: raw-body"},
		{"GET /orgs/marshal-panics/members", 500, "Server Error", "X-Emulator-Error: panic"},
	} {
		w := send(t, h, tc.line, "")
		name, value, _ := strings.Cut(tc.header, ": ")
		got := w.Header().Get(name)
		if name == contract.ErrorHeader { // it has the line of the handler, or that of the panic
			got = regexp.MustCompile(` at kit/server_test\.go:\d+$`).ReplaceAllString(got, "!")
			value += "!"
		}
		if w.Code != tc.status || got != value {
			t.Errorf("%s: %d with %v, want %d with %q", tc.line, w.Code, w.Header(), tc.status, tc.header)
		}
		body := decode(t, w)
		if tc.message != "" && body["message"] != tc.message || strings.Contains(w.Body.String(), "secret") {
			t.Errorf("%s: %s, want the message %q", tc.line, w.Body, tc.message)
		}
		if tc.status != 501 && w.Header().Get(contract.GapHeader) != "" {
			t.Errorf("%s says that it has no handler", tc.line)
		}
	}
	if body := decode(t, send(t, h, "GET /orgs/a/members?role=owner", "")); body["status"] != nil || body["errors"] == nil || body["documentation_url"] == "" {
		t.Errorf("a 422 has the form of the envelope, and the specification gives it another: %v", body)
	}
}

func TestAHandlersErrorDropsItsChanges(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("orgs/get", getOrg)
	s.Handle("teams/list", func(r *Request) (*Response, error) {
		r.Store.Delete("organization", "example-org")
		switch r.Query.Get("page") {
		case "2":
			return JSON(200, []any{}), nil
		case "3":
			return JSON(200, func() {}), nil
		case "4":
			return JSON(0, []any{}), nil
		}
		return nil, Forbidden()
	})
	h := s.Handler()
	for _, page := range []string{"1", "3", "4"} {
		send(t, h, "GET /orgs/x/teams?page="+page, "")
		if w := send(t, h, "GET /orgs/example-org", ""); w.Code != 200 {
			t.Errorf("page %s: a change of a handler that failed is kept: %d", page, w.Code)
		}
	}
	send(t, h, "GET /orgs/x/teams?page=2", "")
	if w := send(t, h, "GET /orgs/example-org", ""); w.Code != 404 {
		t.Errorf("a change of a handler that did not fail is lost: %d", w.Code)
	}
}

func TestAHandlerCannotSpeakForTheKit(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("orgs/get", func(*Request) (*Response, error) {
		r := JSON(503, map[string]any{})
		for _, name := range []string{contract.GapHeader, contract.FaultHeader, contract.ErrorHeader, "X-Other"} {
			r.Header.Set(name, "server-error")
			r.Header[strings.ToLower(name)] = []string{"server-error"}
		}
		return r, nil
	})
	h := send(t, s.Handler(), "GET /orgs/example-org", "").Header()
	if h.Get(contract.GapHeader)+h.Get(contract.FaultHeader)+h.Get(contract.ErrorHeader) != "" || h.Get("X-Other") == "" {
		t.Errorf("the answer has %v", h)
	}
}

func TestHandleRefuses(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("orgs/get", getOrg)
	for _, id := range []string{"orgs/get", "orgs/list-webhooks", "orgs/sso"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s was registered", id)
				}
			}()
			s.Handle(id, getOrg)
		}()
	}
}

func TestLocate(t *testing.T) {
	s := newServer(t, map[string]string{"harness.yaml": strings.Replace(read(t, "harness.yaml"), "prefix: / }", "prefix: / }\n  - { spec: rest, hosts: [uploads.github.com], prefix: /, endpointPrefix: /uploads }", 1)})
	for _, tc := range []struct {
		path    string
		headers []string
		base    string
	}{
		{"/orgs/a", nil, "http://127.0.0.1:18090"},
		{"/uploads/orgs/a", nil, "http://127.0.0.1:18090/uploads"},
		{"/orgs/a", []string{"X-Forwarded-Host: 127.0.0.1:18080", "X-Forwarded-Proto: http"}, "http://127.0.0.1:18080"},
		{"/orgs/a", []string{"X-Forwarded-Host: 127.0.0.1:18080", "X-Forwarded-Proto: http", "X-Forwarded-Prefix: /uploads"}, "http://127.0.0.1:18080/uploads"},
		{"/orgs/a", []string{"X-Forwarded-Host: uploads.github.com", "X-Forwarded-Proto: https"}, "https://uploads.github.com"},
	} {
		r := httptest.NewRequest("GET", tc.path, nil)
		r.Host = "127.0.0.1:18090"
		for _, line := range tc.headers {
			name, value, _ := strings.Cut(line, ": ")
			r.Header.Set(name, value)
		}
		if base, route, path := s.locate(r); base != tc.base || route == nil || path != "/orgs/a" {
			t.Errorf("%s %v: got %s and %s, want %s", tc.path, tc.headers, base, path, tc.base)
		}
	}
}

func read(t *testing.T, name string) string {
	t.Helper()
	data, err := fs.ReadFile(contractWith(t, nil), name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A specification can have a form for its errors that is not the default, and the log holds no credential.
func TestOwnEnvelopeAndLog(t *testing.T) {
	config, line := read(t, "harness.yaml")+"errorEnvelopes: { rest: { schema: \"#/components/schemas/basic-error\", template: { message: \"own: {{.Message}}\" } } }\n", ""
	for level, want := range map[report.Level]string{report.Info: "fails: [value] (*errors.errorString)", report.Warn: "fails: [value] (*errors.errorString)", report.Debug: "fails: no hahaha for [redacted] (*errors.errorString)"} {
		line = ""
		s := newServer(t, map[string]string{"harness.yaml": config}, WithLog(func(l string) { line += l }), WithLogLevel(level))
		s.Handle("orgs/get", func(*Request) (*Response, error) { return nil, errors.New("no hahaha for emu_abcdef0123456789") })
		if body := decode(t, send(t, s.Handler(), "GET /orgs/example-org", "")); body["message"] != "own: Server Error" || !strings.HasSuffix(line, want) {
			t.Errorf("%s: got %v, and the log %q", level, body, line)
		}
		line = ""
		s = newServer(t, nil, WithLog(func(l string) { line += l }), WithLogLevel(level))
		s.Handle("orgs/get", func(*Request) (*Response, error) { panic("no hahaha") })
		if send(t, s.Handler(), "GET /orgs/example-org", ""); strings.Contains(line, "hahaha") != (level == report.Debug) || !strings.Contains(line, "goroutine") {
			t.Errorf("%s: a panic gives the log %q", level, line)
		}
	}
}

// withSpec gives the contract's files with another specification.
func withSpec(t *testing.T, change func(operation func(path string) map[string]any)) map[string]string {
	t.Helper()
	old := read(t, "spec/rest.json")
	var doc map[string]any
	if err := json.Unmarshal([]byte(old), &doc); err != nil {
		t.Fatal(err)
	}
	change(func(path string) map[string]any {
		return doc["paths"].(map[string]any)[path].(map[string]any)["get"].(map[string]any)
	})
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"spec/rest.json": string(data), "spec.lock": strings.Replace(read(t, "spec.lock"), contract.Sum([]byte(old)), contract.Sum(data), 1)}
}

type object = map[string]any

// An error has the form that the specification gives it, also when that is none at all.
func TestErrorsAsTheyAreDeclared(t *testing.T) {
	schema := object{"schema": object{"type": "object", "properties": object{"message": object{"type": "string"}}}}
	for name, tc := range map[string]struct {
		content           any
		contentType, body string
	}{
		"no content":        {nil, "", ""},
		"another type":      {object{"text/html": object{}, "application/problem+json": schema}, "application/problem+json", `{"message":"Not Found"}`},
		"the usual and one": {object{"application/hal+json": object{}, "application/json": schema}, "application/json; charset=utf-8", `{"message":"Not Found"}`},
		"any":               {object{"*/*": schema}, "application/json; charset=utf-8", `{"message":"Not Found"}`},
		"text":              {object{"text/plain": object{}}, "text/plain", "Not Found"},
	} {
		s := newServer(t, withSpec(t, func(operation func(string) map[string]any) {
			answer := object{"description": "x"}
			if tc.content != nil {
				answer["content"] = tc.content
			}
			operation("/orgs/{org}")["responses"].(object)["404"] = answer
		}))
		s.Handle("orgs/get", getOrg)
		w := send(t, s.Handler(), "GET /orgs/none", "")
		if w.Code != 404 || w.Header().Get("Content-Type") != tc.contentType || w.Body.String() != tc.body {
			t.Errorf("%s: %d %q %s", name, w.Code, w.Header().Get("Content-Type"), w.Body)
		}
		folder := s.world.folder
		c, err := openapi.New(folder, "rest")
		if err != nil {
			t.Fatal(err)
		}
		r := &codec.Request{Method: "GET", Path: "/orgs/none", Header: http.Header{}}
		if got := c.CheckResponse(r, c.Identify(r), &codec.Response{Status: w.Code, Header: w.Header(), Body: w.Body.Bytes()}); len(got) != 0 {
			t.Errorf("%s: the kit's own error breaks the specification: %+v", name, got)
		}
	}
}

func TestRaw(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("orgs/get", func(*Request) (*Response, error) { return Raw(200, "text/plain", []byte("a \"log\"\n")), nil })
	if w := send(t, s.Handler(), "GET /orgs/a", ""); w.Code != 200 || w.Body.String() != "a \"log\"\n" || w.Header().Get("Content-Type") != "text/plain" || w.Header().Get(contract.ErrorHeader) != "" {
		t.Errorf("got %d %v %q", w.Code, w.Header(), w.Body)
	}
	// JSON that is written already is JSON, and no text.
	s = newServer(t, nil)
	s.Handle("orgs/get", func(*Request) (*Response, error) { return JSON(200, json.RawMessage(`{"login": "a"}`)), nil })
	if w := send(t, s.Handler(), "GET /orgs/a", ""); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"login":"a"}` || w.Header().Get(contract.ErrorHeader) != "" {
		t.Errorf("got %d %v %q", w.Code, w.Header(), w.Body)
	}
}

// What a handler gets fits the specification, with the numbers as the client wrote them, and both clocks.
func TestWhatAHandlerGets(t *testing.T) {
	s := newServer(t, withSpec(t, func(operation func(string) map[string]any) {
		op := operation("/orgs/{org}/teams")
		op["requestBody"] = object{"required": true, "content": object{"application/json": object{"schema": object{
			"type": "object", "required": []any{"name"}, "properties": object{"name": object{"type": "string"}, "id": object{"type": "integer"}}}}}}
		op["parameters"] = append(op["parameters"].([]any), object{"name": "need", "in": "query", "required": true, "schema": object{"type": "string"}},
			object{"name": "X-Need", "in": "header", "required": true, "schema": object{"type": "string"}})
	}))
	var got *Request
	s.Handle("teams/list", func(r *Request) (*Response, error) { got = r; return JSON(200, []any{}), nil })
	const line, body, need = "GET /orgs/a/teams?need=x", `{"name": "n", "id": 9007199254740993}`, "X-Need: y"
	for name, call := range map[string][3]string{
		"no parameter": {"GET /orgs/a/teams", body, need}, "no header": {line, body, "X-Other: y"}, "no body": {line, "", need},
		"a body without its field": {line, `{"id": 1}`, need}, "a body of another type": {line, `{"name": 1}`, need},
	} {
		if w := send(t, s.Handler(), call[0], call[1], call[2]); w.Code != 422 || got != nil {
			t.Errorf("%s: %d, and the handler got %+v", name, w.Code, got)
		}
	}
	if w := send(t, s.Handler(), line, body, need); w.Code != 200 || got == nil {
		t.Fatalf("a good request: %d %s", w.Code, w.Body)
	}
	if got.Body["name"] != "n" || got.Body["id"] != json.Number("9007199254740993") || got.Query.Get("need") != "x" || got.Path["org"] != "a" {
		t.Errorf("the handler got %+v", got)
	}
	if !got.Clock.Wire.Equal(wire) || !got.Clock.Data.Equal(time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("the clocks are %+v", got.Clock)
	}
}

func TestTheLimitOfABody(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("orgs/get", getOrg)
	for size, status := range map[int]int{maxBody: 200, maxBody + 1: 413} {
		if w := send(t, s.Handler(), "GET /orgs/example-org", strings.Repeat(" ", size)); w.Code != status {
			t.Errorf("%d bytes: %d, want %d", size, w.Code, status)
		}
	}
}

// Requests come at the same time, and each has the whole state for itself. The race detector looks on.
func TestManyRequestsAtOnce(t *testing.T) {
	s := newServer(t, nil)
	count := 0
	s.Handle("orgs/get", func(r *Request) (*Response, error) {
		count++
		org, _ := r.Store.Get("organization", "example-org")
		n, _ := org["public_repos"].(json.Number).Int64()
		org["public_repos"] = n + 1
		return JSON(200, map[string]any{}), r.Store.Put("organization", "", org)
	})
	before := s.loaded.state["organization"].entries["example-org"].object["public_repos"].(json.Number)
	h := s.Handler()
	var all sync.WaitGroup
	const calls = 100
	for range calls {
		all.Go(func() { send(t, h, "GET /orgs/example-org", "") })
	}
	all.Wait()
	was, _ := before.Int64()
	now, _ := s.loaded.state["organization"].entries["example-org"].object["public_repos"].(json.Number).Int64()
	if count != calls || now != was+calls {
		t.Errorf("%d calls, and %d changes are kept", count, now-was)
	}
}

func TestAuthStep(t *testing.T) {
	s := newServer(t, map[string]string{"scenarios/limited.yaml": scenario("state: {}\nauth: [{ token: limited, permissions: { members: none } }]")}, WithScenario("limited"))
	s.Handle("orgs/get", func(r *Request) (*Response, error) {
		if !r.Actor.Can("members", "read") {
			return nil, Forbidden()
		}
		return getOrg(r)
	})
	h := s.Handler()
	for _, tc := range []struct {
		line, value string
		status      int
	}{
		{"GET /orgs/example-org", "Bearer " + s.Creds().Token, 200},
		{"GET /orgs/example-org", "Bearer " + s.Creds().Actors["limited"], 403},
		{"GET /orgs/example-org", "Bearer emu_bad_1", 401},
		{"GET /orgs/example-org", "", 401},
		{"GET /orgs/example-org/teams", "Bearer emu_bad_1", 401}, // before the gap
		{"GET /orgs/example-org/sso", "Bearer emu_bad_1", 401},
		{"POST /app/installations/2001/access_tokens", "Bearer " + s.Creds().Token, 401},
	} {
		if w := send(t, h, tc.line, "", "Authorization: "+tc.value); w.Code != tc.status || decode(t, w)["message"] == "" {
			t.Errorf("%s with %.12s: %d %s, want %d", tc.line, tc.value, w.Code, w.Body, tc.status)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("an emulator can replace the token exchange")
		}
	}()
	s.Handle("apps/create-installation-access-token", getOrg)
}

// appJWT signs as the emulator's App does, with the key beside creds.
func appJWT(t *testing.T, creds string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(filepath.Dir(creds), "app-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	claims := fmt.Sprintf(`{"iss": "1001", "iat": %d, "exp": %d}`, wire.Unix(), wire.Add(time.Minute).Unix())
	text := base64.RawURLEncoding.EncodeToString([]byte(`{"alg": "RS256", "typ": "JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(claims))
	sum := sha256.Sum256([]byte(text))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return text + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// installationToken makes the exchange, and gives the token and when it ends.
func installationToken(t *testing.T, s *Server) (token, expires string) {
	t.Helper()
	w := send(t, s.Handler(), "POST /app/installations/2001/access_tokens", "", "Authorization: Bearer "+appJWT(t, s.creds))
	if w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	body := decode(t, w)
	return body["token"].(string), body["expires_at"].(string)
}

func TestAResetTakesIssuedTokensBack(t *testing.T) {
	s := newServer(t, nil, WithCredsFile(filepath.Join(t.TempDir(), "creds.json")))
	s.Handle("orgs/get", getOrg)
	token, expires := installationToken(t, s)
	if expires != wire.Add(time.Hour).Format(time.RFC3339) {
		t.Errorf("the token of %v expires at %s", wire, expires)
	}
	use := func() int {
		return send(t, s.Handler(), "GET /orgs/example-org", "", "Authorization: Bearer "+token).Code
	}
	if got := use(); got != 200 {
		t.Errorf("the token gives %d", got)
	}
	send(t, s.Handler(), "POST /_emu/reset", "")
	if got := use(); got != 401 {
		t.Errorf("after a reset the token gives %d", got)
	}
	if got := send(t, s.Handler(), "GET /orgs/example-org", "").Code; got != 200 {
		t.Errorf("the emulator's own token gives %d after a reset", got)
	}
}
