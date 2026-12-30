package bench

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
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
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

const (
	jwtURL    = "https://auth.vendor.invalid/token"
	jwtGrant  = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	jwtClient = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

func signingVendor(own string) madeup.Vendor {
	v := clientVendor()
	v.Auth = []string{contract.AuthJWTBearer}
	v.Config = v.Config[:strings.Index(v.Config, "oauth2:")] + "jwtBearer: " + own + "\n"
	return v
}

// clientKey reads the key that a client gets, and what of it may stand nowhere else.
func clientKey(t *testing.T, b *Bench) (key *rsa.PrivateKey, lines []string) {
	t.Helper()
	file, err := b.Creds.WriteClientFile(t.TempDir(), "x")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if b.Creds.JWT.CredentialsFile != "" {
		var account struct {
			Key string `json:"private_key"`
		}
		if err := json.Unmarshal(data, &account); err != nil {
			t.Fatal(err)
		}
		data = []byte(account.Key)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("the client has no key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.(*rsa.PrivateKey), strings.Fields(string(pem.EncodeToMemory(block)))[3:20] // whole lines of base64
}

// No wrong JWT passes, by any use, and at no log level does one of its parts stand in a file.
func TestSignedJWTsThroughTheProxy(t *testing.T) {
	type sent struct {
		use, text string
		foreign   bool
		wrong     bool
	}
	for level, own := range map[report.Level]string{
		report.Debug: `{ uses: [bearer, grant, client], tokenUrl: "` + jwtURL + `", credentialsFile: google-service-account }`,
		report.Info:  `{ uses: [bearer, grant, client], tokenUrl: "` + jwtURL + `" }`,
	} {
		dir := filepath.Join(t.TempDir(), "out")
		b, err := Start(t.Context(), Options{Contract: os.DirFS(madeup.Folder(t, signingVendor(own))), Reports: dir, Level: level, Register: func(s *kit.Server) {
			s.Handle("listThings", func(*kit.Request) (*kit.Response, error) { return kit.JSON(http.StatusOK, []any{}), nil })
		}})
		if err != nil {
			t.Fatal(err)
		}
		key, secrets := clientKey(t, b)
		client, now := b.Creds.JWT, time.Now()
		secrets = append(secrets, client.ClientID, client.KeyID, "elsewhere.invalid", contract.TokenPrefix)
		send := func(method, target, auth, form string) (int, string) {
			t.Helper()
			req, err := http.NewRequest(method, b.Proxy.URL()+target, strings.NewReader(form))
			if err != nil {
				t.Fatal(err)
			}
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			if form != "" {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			resp, err := b.Network.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			data, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			return resp.StatusCode, string(data)
		}
		by := func(use, text string) (int, string) {
			switch use {
			case "bearer":
				return send("GET", "/things", "Bearer "+text, "")
			case "grant":
				return send("POST", "/token", "", url.Values{"grant_type": {jwtGrant}, "assertion": {text}}.Encode())
			}
			return send("POST", "/token", "", url.Values{"grant_type": {"client_credentials"}, "client_assertion_type": {jwtClient}, "client_assertion": {text}, "client_id": {client.ClientID}}.Encode())
		}
		all := map[string]sent{}
		for _, use := range []string{"bearer", "grant", "client"} {
			aud := map[string]string{"bearer": ""}[use]
			if use != "bearer" {
				aud = jwtURL
			}
			good := forged.Good(client.ClientID, aud, now)
			all[use] = sent{use: use, text: forged.Sign(t, key, client.KeyID, good, nil)}
			for name, one := range forged.JWTs(t, key, client.KeyID, good, now) {
				all[use+", "+name] = sent{use, one.Text, one.Foreign, true}
			}
		}
		all["bearer, an assertion"] = sent{"bearer", all["grant"].text, false, true}
		all["grant, a JWT for a call"] = sent{"grant", all["bearer"].text, false, true}
		for name, tc := range all {
			status, body := by(tc.use, tc.text)
			records := b.Records()
			got := records[len(records)-1]
			finding := contract.ReqAuthShape
			if tc.foreign {
				finding = contract.ReqForeignCredential
			}
			at := map[string]string{"bearer": "header/authorization", "grant": "/assertion", "client": "/client_assertion"}[tc.use]
			found := slices.ContainsFunc(got.Findings, func(f contract.Finding) bool { return f.Kind == finding && f.At == at })
			switch {
			case !tc.wrong && (status != 200 || got.Verdict != contract.OK || got.Request.Auth.Kind != contract.AuthJWTBearer):
				t.Errorf("%s: %d %s with %s %v", name, status, body, got.Verdict, got.Findings)
			case tc.wrong && (status < 400 || status >= 500 || got.Verdict != contract.RequestViolation || !found):
				t.Errorf("%s: %d with %s %v, want %s at %s", name, status, got.Verdict, got.Findings, finding, at)
			case tc.foreign && got.Request.Auth.Kind != "":
				t.Errorf("%s: it counts as a sign-in by %s", name, got.Request.Auth.Kind)
			}
			parts := strings.Split(tc.text, ".")
			secrets = append(secrets, tc.text, parts[1])
			if parts[2] != "" {
				secrets = append(secrets, parts[2])
			}
			if tc.use != "bearer" && status == 200 {
				var answer struct {
					Token string `json:"access_token"`
				}
				if err := json.Unmarshal([]byte(body), &answer); err != nil {
					t.Fatal(err)
				}
				secrets = append(secrets, answer.Token)
				if status, _ := by("bearer", answer.Token); status != 200 {
					t.Errorf("%s: the API answers the token with %d", name, status)
				}
			}
		}
		// The key itself in a request is found and not written either.
		block := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
		if status, _ := send("POST", "/token", "", url.Values{"grant_type": {jwtGrant}, "assertion": {string(block)}}.Encode()); status != 401 {
			t.Errorf("the private key as an assertion: %d", status)
		}
		secrets = append(secrets, strings.Fields(string(block))[4:20]...)
		if err := b.Stop(); err != nil {
			t.Fatal(err)
		}
		if judged := judge(t, dir); len(judged.Reasons) == 0 {
			t.Error("the gate passes")
		}
		texts := map[string]string{"the log": strings.Join(b.Log(), "\n")}
		files, err := os.ReadDir(dir)
		if err != nil || len(files) == 0 {
			t.Fatal(err)
		}
		for _, f := range files {
			text, err := os.ReadFile(filepath.Join(dir, f.Name()))
			if err != nil {
				t.Fatal(err)
			}
			texts[f.Name()] = string(text)
		}
		for name, text := range texts {
			for _, secret := range secrets {
				if strings.Contains(text, secret) || strings.Contains(text, base64.StdEncoding.EncodeToString([]byte(secret))) {
					t.Errorf("%s: at the level %v it holds %.24q", name, level, secret)
				}
			}
		}
	}
}

// What another key signed reaches nobody and ends the run, wherever a client puts it, and no file has it.
func TestAForeignJWTInAnyPlace(t *testing.T) {
	for _, level := range []report.Level{report.Debug, report.Info, report.Warn} {
		dir, calls := filepath.Join(t.TempDir(), "out"), 0
		b, err := Start(t.Context(), Options{Contract: os.DirFS(madeup.Folder(t, signingVendor(`{ uses: [bearer, grant], tokenUrl: "`+jwtURL+`", credentialsFile: google-service-account }`))), Reports: dir, Level: level, Register: func(s *kit.Server) {
			s.Handle("listThings", func(*kit.Request) (*kit.Response, error) { calls++; return kit.JSON(http.StatusOK, []any{}), nil })
		}})
		if err != nil {
			t.Fatal(err)
		}
		key, _ := clientKey(t, b)
		other, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		client := b.Creds.JWT
		sign := func(key *rsa.PrivateKey, aud string) string {
			return forged.Sign(t, key, client.KeyID, forged.Good(client.ClientID, aud, time.Now()), nil)
		}
		foreign, good, assertion := sign(other, jwtURL), sign(key, ""), sign(key, jwtURL)
		const isForm, isJSON = "application/x-www-form-urlencoded", "application/json"
		grant := url.Values{"grant_type": {jwtGrant}, "assertion": {foreign}}.Encode()
		for name, tc := range map[string]struct{ method, target, header, value, mediaType, body string }{
			"a header":                        {"GET", "/things", "X-Goog-Iam-Authorization-Token", foreign, "", ""},
			"another word":                    {"GET", "/things", "X-Serverless-Authorization", "Bearer " + foreign, "", ""},
			"a cookie":                        {"GET", "/things", "Cookie", "session=" + foreign, "", ""},
			"binary metadata":                 {"GET", "/things", "X-Some-Bin", base64.StdEncoding.EncodeToString([]byte(foreign)), "", ""},
			"the query":                       {"GET", "/things?q=" + foreign, "", "", "", ""},
			"the path":                        {"GET", "/things/" + foreign, "", "", "", ""},
			"a body":                          {"GET", "/things", "", "", isJSON, `{"a":"` + foreign + `"}`},
			"subject_token":                   {"POST", "/token", "", "", isForm, url.Values{"grant_type": {jwtGrant}, "assertion": {assertion}, "subject_token": {foreign}}.Encode()},
			"an assertion as a text":          {"POST", "/token", "", "", "text/plain", grant},
			"an assertion without a type":     {"POST", "/token", "", "", "", grant},
			"an assertion in a list":          {"POST", "/token", "", "", isJSON, `{"grant_type":"` + jwtGrant + `","assertion":["` + foreign + `"]}`},
			"an assertion at another path":    {"POST", "/token2", "", "", isForm, grant},
			"an assertion in a call":          {"GET", "/things", "", "", isForm, grant},
			"an assertion in the address too": {"POST", "/token?assertion=" + foreign, "", "", isForm, grant},
		} {
			req, err := http.NewRequest(tc.method, b.Proxy.URL()+tc.target, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(tc.target, "/token") {
				req.Header.Set("Authorization", "Bearer "+good)
			}
			if tc.header != "" {
				req.Header.Set(tc.header, tc.value)
			}
			if tc.mediaType != "" {
				req.Header.Set("Content-Type", tc.mediaType)
			}
			resp, err := b.Network.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			records := b.Records()
			got := records[len(records)-1]
			if !slices.ContainsFunc(got.Findings, func(f contract.Finding) bool {
				return f.Kind == contract.ReqForeignCredential && f.Level == contract.LevelFail
			}) || resp.StatusCode != http.StatusUnauthorized || got.Response != nil || calls != 0 {
				t.Errorf("%s: %d with %s %v, and the emulator got %d calls", name, resp.StatusCode, got.Verdict, got.Findings, calls)
			}
		}
		if err := b.Stop(); err != nil {
			t.Fatal(err)
		}
		if len(judge(t, dir).Reasons) == 0 {
			t.Error("the gate passes")
		}
		files, err := os.ReadDir(dir)
		if err != nil || len(files) == 0 {
			t.Fatal(err)
		}
		for _, f := range files {
			text, err := os.ReadFile(filepath.Join(dir, f.Name()))
			if err != nil {
				t.Fatal(err)
			}
			for i, part := range strings.Split(foreign, ".") {
				if strings.Contains(string(text), part) || strings.Contains(string(text), base64.RawStdEncoding.EncodeToString([]byte(part))[:40]) {
					t.Errorf("%s: at the level %v it holds part %d", f.Name(), level, i)
				}
			}
		}
	}
}
