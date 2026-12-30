package kit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
)

const (
	tokenHost = "Host: auth.vendor.invalid"
	formType  = "Content-Type: application/x-www-form-urlencoded"
	grant     = "grant_type=client_credentials"
)

// thingsVendor signs its clients in with client credentials. Its token address is in no specification, unless exchange.
func thingsVendor(oauth2 string, exchange bool) madeup.Vendor {
	v := madeup.Vendor{Auth: []string{contract.AuthOAuth2}, Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
paths:
  /things:
    get: { operationId: listThings, responses: { "200": { description: ok, content: { application/json: { schema: { type: array, items: { type: object } } } } }, "401": { description: no } } }
  /login:
    post:
      operationId: login
      requestBody: { required: true, content: { application/x-www-form-urlencoded: { schema: { type: object } } } }
      responses: { "201": { description: ok, content: { application/json: { schema: { type: object, required: [access_token], properties: { access_token: { type: string }, token_type: { type: string }, expires_in: { type: integer } } } } } }, "401": { description: no } }
`,
		Operations: []contract.ScopeOperation{{ID: "listThings"}},
		Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nrequiredResponseHeaders: [X-Vendor-Request]\n"}
	if exchange {
		v.Operations = append(v.Operations, contract.ScopeOperation{ID: "login", Use: contract.UseAuth, Errors: []int{400}})
		v.Exchange = map[string]string{contract.AuthOAuth2: "login"}
	} else {
		v.Config += "oauth2: { tokenUrl: \"https://auth.vendor.invalid/oauth/token\"" + oauth2 + " }\n"
	}
	return v
}

func thingsServer(t *testing.T, v madeup.Vendor, options ...Option) (*Server, http.Handler, *contract.CredsOAuth2) {
	t.Helper()
	s, err := New(os.DirFS(madeup.Folder(t, v)), options...)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return wire }
	s.Handle("listThings", func(r *Request) (*Response, error) {
		if !r.Actor.Can("things", "read") {
			return nil, Forbidden()
		}
		return JSON(http.StatusOK, []any{}), nil
	})
	return s, s.Handler(), s.Creds().OAuth2
}

// ask asks for a token with a form.
func ask(t *testing.T, h http.Handler, line, form string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	return send(t, h, line, form, append([]string{"Authorization: ", formType}, headers...)...)
}

func statusOfThings(t *testing.T, h http.Handler, token string) int {
	t.Helper()
	return send(t, h, "GET /things", "", "Authorization: Bearer "+token).Code
}

func TestTokensForClientCredentials(t *testing.T) {
	s, h, creds := thingsServer(t, thingsVendor(`, expiresIn: 600`, false))
	inBody := grant + "&client_id=" + creds.ClientID + "&client_secret=" + creds.ClientSecret
	basic := func(id, secret string) string {
		r := &http.Request{Header: http.Header{}}
		r.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))
		return "Authorization: " + r.Header.Get("Authorization")
	}
	for name, tc := range map[string]struct {
		form    string
		headers []string
		status  int
		code    string // of the error; empty: a token
	}{
		"in the body":     {inBody, nil, 200, ""},
		"in the header":   {grant + "&scope=r+w", []string{basic(creds.ClientID, creds.ClientSecret)}, 200, ""},
		"a wrong secret":  {inBody + "x", nil, 401, "invalid_client"},
		"a wrong id":      {grant, []string{basic(creds.ClientID+"x", creds.ClientSecret)}, 401, "invalid_client"},
		"a token instead": {grant, []string{basic(creds.ClientID, s.Creds().Token)}, 401, "invalid_client"},
		"nothing":         {grant, nil, 401, "invalid_client"},
		"another grant":   {strings.Replace(inBody, "client_credentials", "refresh_token", 1), nil, 400, "unsupported_grant_type"},
		"no grant":        {strings.TrimPrefix(inBody, grant), nil, 400, "invalid_request"},
		"no JSON here":    {`{"grant_type": "client_credentials"}`, []string{"Content-Type: application/json"}, 400, "invalid_request"},
	} {
		w := ask(t, h, "POST /oauth/token", tc.form, append([]string{tokenHost}, tc.headers...)...)
		body := decode(t, w)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: got %d with %v: %s", name, w.Code, w.Header(), w.Body)
		}
		if tc.code != "" {
			if body["error"] != tc.code || body["access_token"] != nil || (w.Header().Get("WWW-Authenticate") != "") != (tc.status == 401 && tc.headers != nil) {
				t.Errorf("%s: got %s with %v", name, w.Body, w.Header())
			}
			continue
		}
		token, _ := body["access_token"].(string)
		if body["token_type"] != "Bearer" || body["expires_in"] != 600.0 || !strings.HasPrefix(token, contract.TokenPrefix) || (body["scope"] == "r w") != strings.Contains(tc.form, "scope") {
			t.Errorf("%s: got %s", name, w.Body)
		}
		if got := statusOfThings(t, h, token); got != 200 {
			t.Errorf("%s: the API answers the token with %d", name, got)
		}
	}
	// The API takes such a token only.
	for name, value := range map[string]string{"the secret": creds.ClientSecret, "the id": creds.ClientID, "a fixed token": s.Creds().Token, "another fixed token": s.Creds().Bearer, "none": "", "one that nobody gave": contract.TokenPrefix + strings.Repeat("a", 32)} {
		if got := statusOfThings(t, h, value); got != 401 {
			t.Errorf("%s: the API answers with %d", name, got)
		}
	}
	// In endpoint mode the address is on the harness's own host.
	if w := ask(t, h, "POST /oauth/token", inBody); w.Code != 200 {
		t.Errorf("without the vendor's host: %d", w.Code)
	}
	if w := ask(t, h, "GET /oauth/token", ""); w.Code == 200 {
		t.Error("a GET gives a token")
	}
}

// A token runs out by the scenario's clock, or by the time that goes by. A reset takes all of them back.
func TestATokenRunsOut(t *testing.T) {
	s, h, creds := thingsServer(t, thingsVendor("", false))
	form := grant + "&client_id=" + creds.ClientID + "&client_secret=" + creds.ClientSecret
	fresh := func() string {
		t.Helper()
		body := decode(t, ask(t, h, "POST /oauth/token", form, tokenHost))
		if body["expires_in"] != 5.0 {
			t.Errorf("got %v", body)
		}
		return body["access_token"].(string)
	}
	admin := func(line, body string) {
		t.Helper()
		if w := send(t, h, line, body); w.Code/100 != 2 {
			t.Fatalf("%s: %d %s", line, w.Code, w.Body)
		}
	}
	const short = `{"apiVersion": "harness.ccf.dev/v1alpha1", "kind": "Scenario", "metadata": {"name": "short", "description": "Tokens that run out"}, "extends": "baseline", "state": {}, "tokenLife": "5s"}`
	admin("POST /_emu/seed", short)
	token := fresh()
	admin("POST /_emu/clock", `{"advance": "4s"}`)
	if got := statusOfThings(t, h, token); got != 200 {
		t.Errorf("after 4 seconds: %d", got)
	}
	admin("POST /_emu/clock", `{"advance": "1s"}`)
	if got := statusOfThings(t, h, token); got != 401 {
		t.Errorf("after 5 seconds: %d", got)
	}
	if token = fresh(); statusOfThings(t, h, token) != 200 {
		t.Error("a new token is refused after the clock moved")
	}
	s.now = func() time.Time { return wire.Add(5 * time.Second) }
	if got := statusOfThings(t, h, token); got != 401 {
		t.Errorf("after 5 seconds of the wire: %d", got)
	}
	token = fresh()
	admin("POST /_emu/reset", "")
	if got := statusOfThings(t, h, token); got != 401 {
		t.Errorf("after a reset: %d", got)
	}
}

func TestAnActorGetsATokenOfItsOwn(t *testing.T) {
	v := thingsVendor("", false)
	dir := madeup.Folder(t, v)
	limited := "apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: limited, description: One that may less }\nextends: baseline\nstate: {}\nauth: [{ token: weak, permissions: { things: none } }]\n"
	if err := os.WriteFile(filepath.Join(dir, "scenarios", "limited.yaml"), []byte(limited), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := New(os.DirFS(dir), WithScenario("limited"))
	if err != nil {
		t.Fatal(err)
	}
	s.Handle("listThings", func(r *Request) (*Response, error) {
		if !r.Actor.Can("things", "read") {
			return nil, Forbidden()
		}
		return JSON(http.StatusOK, []any{}), nil
	})
	h, creds := s.Handler(), s.Creds()
	for secret, want := range map[string]int{creds.Actors["weak"]: 403, creds.OAuth2.ClientSecret: 200} {
		body := decode(t, ask(t, h, "POST /oauth/token", grant+"&client_id="+creds.OAuth2.ClientID+"&client_secret="+secret, tokenHost))
		if got := statusOfThings(t, h, body["access_token"].(string)); got != want {
			t.Errorf("got %d, want %d", got, want)
		}
	}
	if got := statusOfThings(t, h, creds.Actors["weak"]); got != 401 {
		t.Errorf("the API takes an actor's secret: %d", got)
	}
}

// The plan can name the vendor's own operation. The answers have to fit its specification then.
func TestATokenFromAnOperationOfTheVendor(t *testing.T) {
	_, h, creds := thingsServer(t, thingsVendor("", true))
	w := ask(t, h, "POST /login", grant+"&client_id="+creds.ClientID+"&client_secret="+creds.ClientSecret)
	var body struct {
		Token string `json:"access_token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 201 || statusOfThings(t, h, body.Token) != 200 {
		t.Errorf("got %d %s", w.Code, w.Body)
	}
	if w := ask(t, h, "POST /login", grant+"&client_id="+creds.ClientID+"&client_secret=x"); w.Code != 401 || w.Body.Len() != 0 {
		t.Errorf("the specification has no body for a 401: got %d %s", w.Code, w.Body)
	}
	// An answer has what its specification declares, and no more.
	const all = ", token_type: { type: string }, expires_in: { type: integer }"
	for declared, want := range map[string]int{all: 3, "": 1, all + ", scope: { type: string }": 4, ", token_type: { type: string }": 2} {
		v := thingsVendor("", true)
		v.Spec = strings.Replace(v.Spec, all, declared, 1)
		_, h, creds := thingsServer(t, v)
		w := ask(t, h, "POST /login", grant+"&scope=r&client_id="+creds.ClientID+"&client_secret="+creds.ClientSecret)
		if body := decode(t, w); w.Code != 201 || len(body) != want || body["access_token"] == nil {
			t.Errorf("with %q: got %d %s", declared, w.Code, w.Body)
		}
	}
}

func TestFaultsOfTheTokenAddress(t *testing.T) {
	_, h, creds := thingsServer(t, thingsVendor("", false))
	form := grant + "&client_id=" + creds.ClientID + "&client_secret=" + creds.ClientSecret
	play := func(op string, status string) int {
		return send(t, h, "PUT /_emu/faults", `{"faults": [{"kind": "status", "op": "`+op+`", "status": `+status+`}]}`).Code
	}
	if got := play("*", "401"); got != 204 {
		t.Errorf("a fault for all: %d", got)
	}
	if w := ask(t, h, "POST /oauth/token", form, tokenHost); w.Code != 200 {
		t.Errorf("a fault of the API hits the token address: %d", w.Code)
	}
	for status, code := range map[int]string{400: "invalid_request", 401: "invalid_client"} {
		if got := play(contract.TokenOperation, strconv.Itoa(status)); got != 204 {
			t.Errorf("a fault for the token address: %d", got)
		}
		if w := ask(t, h, "POST /oauth/token", form, tokenHost); w.Code != status || decode(t, w)["error"] != code {
			t.Errorf("got %d %s, want %s", w.Code, w.Body, code)
		}
	}
}

// Nothing serves with an address that a person has still to write: the suite, kittest and the emulator all begin here.
func TestATokenAddressToWrite(t *testing.T) {
	for address, want := range map[string]bool{contract.TokenURLToWrite: true, "https://auth.example.com/oauth/token": true, "https://auth.vendor.invalid/oauth/token": false} {
		v := madeup.Vendor{Auth: []string{contract.AuthOAuth2}, Operations: []contract.ScopeOperation{{ID: "listThings"}}, Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
paths: { /things: { get: { operationId: listThings, responses: { "200": { description: ok, content: { application/json: { schema: { type: array, items: { type: object } } } } } } } } }
`, Config: "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\noauth2: { tokenUrl: \"" + address + "\" }\n"}
		if _, err := New(os.DirFS(madeup.Folder(t, v))); (err != nil) != want || want && !strings.Contains(err.Error(), "look into the vendor's documentation") {
			t.Errorf("%s: %v", address, err)
		}
	}
}
