package bench

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

func clientVendor() madeup.Vendor {
	return madeup.Vendor{Auth: []string{contract.AuthOAuth2}, Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
paths:
  /things: { get: { operationId: listThings, responses: { "200": { description: ok, content: { application/json: { schema: { type: array, items: { type: object } } } } }, "401": { description: no } } } }
`,
		Operations: []contract.ScopeOperation{{ID: "listThings"}},
		Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\noauth2: { tokenUrl: \"https://auth.vendor.invalid/oauth/token\", bodies: [form, json] }\n"}
}

// Whatever a client does wrong with its credentials is found, and nothing of a credential is written down.
func TestClientCredentialsThroughTheProxy(t *testing.T) {
	const foreign = "Secret-From-Elsewhere-0123456789"
	basic := func(user, password string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
	}
	const form, asJSON = "application/x-www-form-urlencoded", "application/json"
	type request struct{ method, target, media, auth, body string }
	folder := os.DirFS(madeup.Folder(t, clientVendor()))
	for name, tc := range map[string]struct {
		do      func(c contract.Creds, token string) request
		status  int
		verdict contract.Verdict
		finding string // kind and place; empty: none
		kind    string // of auth, in the transcript
	}{
		"a token, by a form": {func(c contract.Creds, _ string) request {
			return request{"POST", "/oauth/token", form, "", "grant_type=client_credentials&client_id=" + c.OAuth2.ClientID + "&client_secret=" + c.OAuth2.ClientSecret}
		}, 200, contract.OK, "", contract.AuthOAuth2},
		"a token, by the header": {func(c contract.Creds, _ string) request {
			return request{"POST", "/oauth/token", form, basic(c.OAuth2.ClientID, c.OAuth2.ClientSecret), "grant_type=client_credentials"}
		}, 200, contract.OK, "", contract.AuthOAuth2},
		"a token, by JSON": {func(c contract.Creds, _ string) request {
			return request{"POST", "/oauth/token", asJSON, "", `{"grant_type": "client_credentials", "client_id": "` + c.OAuth2.ClientID + `", "client_secret": "` + c.OAuth2.ClientSecret + `"}`}
		}, 200, contract.OK, "", contract.AuthOAuth2},
		"a call with the token": {func(_ contract.Creds, token string) request {
			return request{"GET", "/things", "", "Bearer " + token, ""}
		}, 200, contract.OK, "", contract.AuthOAuth2},
		"a wrong secret of the emulator": {func(c contract.Creds, _ string) request {
			return request{"POST", "/oauth/token", form, basic(c.OAuth2.ClientID, c.Token), "grant_type=client_credentials"}
		}, 401, contract.OK, "", ""},
		"a foreign secret in a form": {func(c contract.Creds, _ string) request {
			return request{"POST", "/oauth/token", form, "", "grant_type=client_credentials&client_id=" + c.OAuth2.ClientID + "&client_secret=" + foreign}
		}, 401, contract.RequestViolation, "req.foreign-credential /client_secret", ""},
		"a foreign id in a form": {func(c contract.Creds, _ string) request {
			return request{"POST", "/oauth/token", form, "", "grant_type=client_credentials&client_id=" + foreign + "&client_secret=" + c.OAuth2.ClientSecret}
		}, 401, contract.RequestViolation, "req.foreign-credential /client_id", ""},
		"a foreign id in JSON": {func(c contract.Creds, _ string) request {
			return request{"POST", "/oauth/token", asJSON, "", `{"grant_type": "client_credentials", "client_id": "` + foreign + `", "client_secret": "` + c.OAuth2.ClientSecret + `", "note": "` + foreign + `"}`}
		}, 401, contract.RequestViolation, "req.foreign-credential /client_id", ""},
		"a foreign secret in the header": {func(c contract.Creds, _ string) request {
			return request{"POST", "/oauth/token", form, basic(c.OAuth2.ClientID, foreign), "grant_type=client_credentials"}
		}, 401, contract.RequestViolation, "req.foreign-credential header/authorization", ""},
		"a foreign id in the header": {func(c contract.Creds, _ string) request {
			return request{"POST", "/oauth/token", form, basic(foreign, c.OAuth2.ClientSecret), "grant_type=client_credentials"}
		}, 401, contract.RequestViolation, "req.foreign-credential header/authorization", ""},
		"a foreign id that is the secret too": {func(contract.Creds, string) request {
			return request{"POST", "/oauth/token", form, basic(foreign, foreign), "grant_type=client_credentials"}
		}, 401, contract.RequestViolation, "req.foreign-credential header/authorization", ""},
		"the same in a form": {func(contract.Creds, string) request {
			return request{"POST", "/oauth/token", form, "", "grant_type=client_credentials&client_id=" + foreign + "&client_secret=" + foreign}
		}, 401, contract.RequestViolation, "req.foreign-credential /client_id", ""},
		"the emulator's id as the secret": {func(c contract.Creds, _ string) request {
			return request{"POST", "/oauth/token", form, basic(c.OAuth2.ClientID, c.OAuth2.ClientID), "grant_type=client_credentials"}
		}, 401, contract.OK, "", ""},
		"a foreign token": {func(contract.Creds, string) request { return request{"GET", "/things", "", "Bearer " + foreign, ""} },
			401, contract.RequestViolation, "req.foreign-credential header/authorization", ""},
		"a refresh token": {func(c contract.Creds, _ string) request {
			return request{"POST", "/oauth/token", form, "", "grant_type=refresh_token&refresh_token=" + foreign + "&client_id=" + c.OAuth2.ClientID + "&client_secret=" + c.OAuth2.ClientSecret}
		}, 401, contract.RequestViolation, "req.foreign-credential /refresh_token", ""},
		"another grant": {func(c contract.Creds, _ string) request {
			return request{"POST", "/oauth/token", form, "", "grant_type=password&client_id=" + c.OAuth2.ClientID + "&client_secret=" + c.OAuth2.ClientSecret}
		}, 400, contract.RequestViolation, "req.body-invalid /grant_type", contract.AuthOAuth2},
		"the secret in the header of the API": {func(c contract.Creds, _ string) request {
			return request{"GET", "/things", "", "Bearer " + c.OAuth2.ClientSecret, ""}
		}, 401, contract.RequestViolation, "req.auth-shape header/authorization", contract.AuthOAuth2},
		"the secret in another header": {func(c contract.Creds, token string) request {
			return request{"GET", "/things", "", "Bearer " + token, "X-Client-Secret: " + c.OAuth2.ClientSecret}
		}, 200, contract.RequestViolation, "req.auth-shape header/x-client-secret", contract.AuthOAuth2},
		"a fixed token": {func(c contract.Creds, _ string) request {
			return request{"GET", "/things", "", "Bearer " + c.Token, ""}
		}, 401, contract.RequestViolation, "req.auth-shape header/authorization", contract.AuthPAT},
		"no token": {func(contract.Creds, string) request { return request{"GET", "/things", "", "", ""} },
			401, contract.RequestViolation, "req.auth-shape header/authorization", ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "out")
			b, err := Start(t.Context(), Options{Contract: folder, Reports: dir, Register: func(s *kit.Server) {
				s.Handle("listThings", func(*kit.Request) (*kit.Response, error) { return kit.JSON(http.StatusOK, []any{}), nil })
			}})
			if err != nil {
				t.Fatal(err)
			}
			send := func(r request) (int, []byte) {
				t.Helper()
				body := r.body
				if r.method == http.MethodGet {
					body = ""
				}
				req, err := http.NewRequest(r.method, b.Proxy.URL()+r.target, strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				for header, value := range map[string]string{"Content-Type": r.media, "Authorization": r.auth} {
					if value != "" {
						req.Header.Set(header, value)
					}
				}
				if name, value, more := strings.Cut(r.body, ": "); more && r.method == http.MethodGet {
					req.Header.Set(name, value)
				}
				resp, err := b.Network.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				data, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				return resp.StatusCode, data
			}
			var answer struct {
				Token string `json:"access_token"`
			}
			status, data := send(request{"POST", "/oauth/token", form, basic(b.Creds.OAuth2.ClientID, b.Creds.OAuth2.ClientSecret), "grant_type=client_credentials"})
			if err := json.Unmarshal(data, &answer); err != nil || status != 200 || answer.Token == "" {
				t.Fatalf("no token: %d %s", status, data)
			}
			if status, data := send(tc.do(b.Creds.Creds, answer.Token)); status != tc.status {
				t.Errorf("got %d %s, want %d", status, data, tc.status)
			}
			if err := b.Stop(); err != nil {
				t.Fatal(err)
			}
			records, err := report.Records(dir)
			if err != nil || len(records) != 2 {
				t.Fatalf("%d records, %v", len(records), err)
			}
			got, findings := records[1], []string{}
			for _, f := range got.Findings {
				findings = append(findings, f.Kind+" "+f.At)
			}
			if got.Verdict != tc.verdict || tc.finding == "" && len(findings) > 0 || tc.finding != "" && !slices.Contains(findings, tc.finding) || got.Request.Auth.Kind != tc.kind {
				t.Errorf("got %s, %q and %+v, want %s, %s and %q", got.Verdict, findings, got.Request.Auth, tc.verdict, tc.finding, tc.kind)
			}
			if judged := judge(t, dir); (len(judged.Reasons) > 0) != (tc.verdict != contract.OK || tc.status == 401) {
				t.Errorf("the gate says %q", judged.Reasons)
			}
			files, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range files {
				text, err := os.ReadFile(filepath.Join(dir, f.Name()))
				if err != nil {
					t.Fatal(err)
				}
				for _, secret := range []string{foreign, contract.TokenPrefix, base64.StdEncoding.EncodeToString([]byte(foreign))[:20]} {
					if strings.Contains(string(text), secret) {
						t.Errorf("%s holds a credential", f.Name())
					}
				}
			}
		})
	}
}
