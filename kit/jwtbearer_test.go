package kit

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/forged"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

const (
	forGrant  = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	forClient = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	jwtURL    = "https://auth.vendor.invalid/token"
	hereToken = "http://127.0.0.1:18090/token" // as send has the emulator's host
)

// signedServer has clients that sign a JWT, with the key alone. Its log is in log.
func signedServer(t *testing.T, own string) (s *Server, h http.Handler, key *rsa.PrivateKey, log *[]string) {
	t.Helper()
	v := thingsVendor("", false)
	v.Auth = []string{contract.AuthJWTBearer}
	v.Config = v.Config[:strings.Index(v.Config, "oauth2:")] + "jwtBearer: " + own + "\n"
	creds := filepath.Join(t.TempDir(), "creds.json")
	log = new([]string)
	s, err := New(os.DirFS(madeup.Folder(t, v)), WithCredsFile(creds), WithLogLevel(report.Debug), WithLog(func(line string) { *log = append(*log, line) }))
	if err != nil {
		t.Fatal(err)
	}
	s.Handle("listThings", func(*Request) (*Response, error) { return JSON(http.StatusOK, []any{}), nil })
	data, err := os.ReadFile(filepath.Join(filepath.Dir(creds), s.Creds().JWT.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Handler(), parsed.(*rsa.PrivateKey), log
}

// both are the requests for a token with a JWT, by its use.
func both(assertion string) map[string]string {
	return map[string]string{
		"grant":  url.Values{"grant_type": {forGrant}, "assertion": {assertion}}.Encode(),
		"client": url.Values{"grant_type": {"client_credentials"}, "client_assertion_type": {forClient}, "client_assertion": {assertion}, "scope": {"read"}}.Encode(),
	}
}

func TestTokensForASignedJWT(t *testing.T) {
	s, h, key, log := signedServer(t, `{ uses: [grant, client], tokenUrl: "`+jwtURL+`" }`)
	client, now := s.Creds().JWT, time.Now()
	good := func(aud string) forged.Claims { return forged.Good(client.ClientID, aud, now) }
	for _, aud := range []string{jwtURL, hereToken} {
		for use, form := range both(forged.Sign(t, key, client.KeyID, good(aud), nil)) {
			w := ask(t, h, "POST /token", form)
			body := decode(t, w)
			token, _ := body["access_token"].(string)
			if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || body["token_type"] != "Bearer" || body["expires_in"] != 3600.0 || !strings.HasPrefix(token, contract.TokenPrefix) || (body["scope"] == "read") != (use == "client") {
				t.Errorf("%s: got %d %v", use, w.Code, body)
			}
			if got := statusOfThings(t, h, token); got != 200 {
				t.Errorf("%s: the API answers the token with %d", use, got)
			}
		}
	}
	wrong := map[string]struct {
		status int
		code   string
	}{"grant": {400, "invalid_grant"}, "client": {401, "invalid_client"}}
	refused := forged.JWTs(t, key, client.KeyID, good(jwtURL), now)
	refused["a JWT for the API"] = forged.JWT{Text: forged.Sign(t, key, client.KeyID, good(""), nil)}
	for name, one := range refused {
		for use, form := range both(one.Text) {
			w := ask(t, h, "POST /token", form)
			body := decode(t, w)
			if w.Code != wrong[use].status || body["error"] != wrong[use].code || body["access_token"] != nil {
				t.Errorf("%s as %s: got %d %v", name, use, w.Code, body)
			}
			why, _ := body["error_description"].(string)
			for _, value := range []string{one.Text, "elsewhere", "other", client.ClientID, client.KeyID} {
				if why == "" || strings.Contains(strings.ReplaceAll(why, "another", ""), value) {
					t.Errorf("%s as %s: the answer says %q", name, use, why)
				}
			}
		}
		if got := statusOfThings(t, h, one.Text); got != 401 {
			t.Errorf("%s: the API answers with %d", name, got)
		}
	}
	// The API takes what the token address gave, and no JWT.
	for name, value := range map[string]string{"an assertion": forged.Sign(t, key, client.KeyID, good(jwtURL), nil), "a JWT for a call": forged.Sign(t, key, client.KeyID, good(""), nil), "a fixed token": s.Creds().Token} {
		if got := statusOfThings(t, h, value); got != 401 {
			t.Errorf("%s: the API answers with %d", name, got)
		}
	}
	if w := ask(t, h, "POST /token", "grant_type=refresh_token&refresh_token=x"); w.Code != 400 || decode(t, w)["error"] != "unsupported_grant_type" {
		t.Errorf("another grant: %d %s", w.Code, w.Body)
	}
	if slices.ContainsFunc(*log, func(line string) bool {
		return strings.Contains(line, client.ClientID) || strings.Contains(line, "eyJ")
	}) {
		t.Errorf("the log has a credential: %q", *log)
	}
}

// Where the vendor takes the JWT for a call there is no token address, unless it takes it there too.
func TestASignedJWTForACall(t *testing.T) {
	s, h, key, _ := signedServer(t, "{ uses: [bearer] }")
	client, now := s.Creds().JWT, time.Now()
	good := forged.Good(client.ClientID, "", now)
	jwt := forged.Sign(t, key, client.KeyID, good, nil)
	if got := statusOfThings(t, h, jwt); got != 200 {
		t.Errorf("the JWT: %d", got)
	}
	for name, one := range forged.JWTs(t, key, client.KeyID, good, now) {
		if got := statusOfThings(t, h, one.Text); got != 401 {
			t.Errorf("%s: %d", name, got)
		}
	}
	if w := ask(t, h, "POST /token", both(jwt)["grant"]); w.Code == 200 {
		t.Error("there is a token address")
	}
	// A client that goes on with a JWT that has run out is found without a wait of an hour.
	if w := send(t, h, "POST /_emu/clock", `{"advance": "1h"}`); w.Code/100 != 2 {
		t.Fatal(w.Body)
	}
	if got := statusOfThings(t, h, jwt); got != 401 {
		t.Errorf("an hour later: %d", got)
	}
	if got := statusOfThings(t, h, forged.Sign(t, key, client.KeyID, good, forged.Claims{"jti": "2"})); got != 200 {
		t.Errorf("a new JWT: %d", got)
	}
}

func TestATokenForAJWTRunsOut(t *testing.T) {
	s, h, key, _ := signedServer(t, `{ uses: [grant], tokenUrl: "`+jwtURL+`" }`)
	client := s.Creds().JWT
	const short = `{"apiVersion": "harness.ccf.dev/v1alpha1", "kind": "Scenario", "metadata": {"name": "short", "description": "Tokens that run out"}, "extends": "baseline", "state": {}, "tokenLife": "5s"}`
	if w := send(t, h, "POST /_emu/seed", short); w.Code/100 != 2 {
		t.Fatal(w.Body)
	}
	form := both(forged.Sign(t, key, client.KeyID, forged.Good(client.ClientID, jwtURL, time.Now()), nil))["grant"]
	body := decode(t, ask(t, h, "POST /token", form))
	token, _ := body["access_token"].(string)
	if body["expires_in"] != 5.0 || statusOfThings(t, h, token) != 200 {
		t.Errorf("got %v", body)
	}
	if w := send(t, h, "POST /_emu/clock", `{"advance": "5s"}`); w.Code/100 != 2 || statusOfThings(t, h, token) != 401 {
		t.Error("the token does not run out")
	}
}
