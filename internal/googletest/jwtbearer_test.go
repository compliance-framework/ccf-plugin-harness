package googletest

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/httptransport"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/kit/kittest"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

const scope = "https://www.googleapis.com/auth/cloud-platform.read-only"

// get is a client of Google's auth library. It finds its credentials as every such client does, by
// GOOGLE_APPLICATION_CREDENTIALS, and signs its calls or asks for a token.
func get(ctx context.Context, use, api string, transport http.RoundTripper) (int, error) {
	o := &credentials.DetectOptions{Scopes: []string{scope}, UseSelfSignedJWT: use == contract.JWTAsToken}
	if transport != nil {
		o.Client = &http.Client{Transport: transport}
	}
	creds, err := credentials.DetectDefault(o)
	if err != nil {
		return 0, err
	}
	c, err := httptransport.NewClient(&httptransport.Options{Credentials: creds, BaseRoundTripper: transport, DisableTelemetry: true})
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api, nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, err = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, err
}

const google = `{ uses: [bearer, grant], tokenUrl: "https://oauth2.vendor.invalid/token", credentialsFile: google-service-account }`

func folder(t *testing.T, own string) string {
	t.Helper()
	return madeup.Folder(t, madeup.Vendor{Auth: []string{contract.AuthJWTBearer}, Operations: []contract.ScopeOperation{{ID: "listThings"}}, Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
paths: { /things: { get: { operationId: listThings, responses: { "200": { description: ok, content: { application/json: { schema: { type: array, items: { type: object } } } } } } } } }
`, Config: "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\njwtBearer: " + own + "\n"})
}

func things(s *kit.Server) {
	s.Handle("listThings", func(*kit.Request) (*kit.Response, error) { return kit.JSON(http.StatusOK, []any{}), nil })
}

// In a test of a plugin, by kittest.
func TestSignInWithKittest(t *testing.T) {
	for use, calls := range map[string]int{contract.JWTAsToken: 1, contract.JWTForGrant: 2} {
		t.Run(use, func(t *testing.T) {
			e := kittest.Start(t, os.DirFS(folder(t, google)), things)
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", e.CredentialsFile)
			if status, err := get(t.Context(), use, e.URL+"things", nil); err != nil || status != http.StatusOK {
				t.Errorf("%d, %v", status, err)
			}
			records := e.Transcript()
			if len(records) != calls {
				t.Fatalf("%d calls", len(records))
			}
			for _, r := range records {
				if r.Verdict != contract.OK || r.Request.Auth.Kind != contract.AuthJWTBearer {
					t.Errorf("%s: %s by %q, %v", r.Op, r.Verdict, r.Request.Auth.Kind, r.Findings)
				}
			}
		})
	}
}

// harness builds the command once for a test.
func harness(t *testing.T) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "harness")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", name, "github.com/compliance-framework/ccf-plugin-harness/cmd/harness").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return name
}

// The test's own program is the client when TEST_USE says so.
func TestClient(t *testing.T) {
	use := os.Getenv("TEST_USE")
	if use == "" {
		t.Skip("this is the command of TestSignInWithTheCommand")
	}
	address := os.Getenv("TEST_API")
	if address == "" {
		address = os.Getenv("EMU_URL") + "things"
	}
	status, err := get(t.Context(), use, address, clientOf(t))
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Errorf("the status is %d", status)
	}
}

// clientOf goes by the variables of the run, as a plugin's process does. offline has set others in this process.
func clientOf(t *testing.T) http.RoundTripper {
	t.Helper()
	proxy, err := url.Parse(os.Getenv("TEST_PROXY"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(data)
	return &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, Proxy: func(r *http.Request) (*url.URL, error) {
		if r.URL.Hostname() == "127.0.0.1" {
			return nil, nil
		}
		return proxy, nil
	}}
}

// By harness run, in both modes, with the variables that a command gets and with a file of somebody else.
func TestSignInWithTheCommand(t *testing.T) {
	command := harness(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, creds := folder(t, google), filepath.Join(t.TempDir(), "creds.json")
	s, err := kit.New(os.DirFS(dir), kit.WithCredsFile(creds))
	if err != nil {
		t.Fatal(err)
	}
	things(s)
	emulator := httptest.NewServer(s.Handler())
	t.Cleanup(emulator.Close)
	const api = "https://api.vendor.invalid/things"
	foreign, marks := foreignAccount(t)
	for name, tc := range map[string]struct {
		mode, use, api, file string
		calls                int
		pass                 bool
	}{
		"a call, endpoint":            {"endpoint", contract.JWTAsToken, "", "", 1, true},
		"a grant, endpoint":           {"endpoint", contract.JWTForGrant, "", "", 2, true},
		"a call, forward":             {"forward", contract.JWTAsToken, api, "", 1, true},
		"a grant, forward":            {"forward", contract.JWTForGrant, api, "", 2, true},
		"a call of another, endpoint": {"endpoint", contract.JWTAsToken, "", foreign, 1, false},
		"a call of another, forward":  {"forward", contract.JWTAsToken, api, foreign, 1, false},
		"a grant of another, forward": {"forward", contract.JWTForGrant, api, foreign, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			temp, out := t.TempDir(), filepath.Join(t.TempDir(), "out")
			script := `TEST_PROXY="$HTTPS_PROXY" exec "$0" -test.run='^TestClient$'`
			if tc.file != "" {
				script = `GOOGLE_APPLICATION_CREDENTIALS='` + tc.file + `' ` + script
			}
			cmd := exec.CommandContext(t.Context(), command, "run", "--contract", dir, "--upstream", emulator.URL, "--creds", creds, "--out", out, "--mode", tc.mode, "--log-level", "debug", "--", "sh", "-c", script, self)
			cmd.Env = append(os.Environ(), "TMPDIR="+temp, "TEST_USE="+tc.use, "TEST_API="+tc.api)
			text, err := cmd.CombinedOutput()
			if (err == nil) != tc.pass || !tc.pass && !strings.Contains(string(text), contract.ReqForeignCredential) {
				t.Errorf("%v: %s", err, text)
			}
			records, err := report.Records(out)
			if err != nil || len(records) != tc.calls {
				t.Fatalf("%d calls, %v: %s", len(records), err, text)
			}
			for _, r := range records {
				if (r.Verdict == contract.OK) != tc.pass || (r.Request.Auth.Kind == contract.AuthJWTBearer) != tc.pass {
					t.Errorf("%s: %s by %q, %v", r.Op, r.Verdict, r.Request.Auth.Kind, r.Findings)
				}
			}
			if left, err := os.ReadDir(temp); err != nil || len(left) != 0 {
				t.Errorf("there is still %v, %v", left, err)
			}
			files, err := os.ReadDir(out)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range files {
				if f.Name() == "ca.pem" { // the certificates that this machine trusts, in base64
					continue
				}
				data, err := os.ReadFile(filepath.Join(out, f.Name()))
				if err != nil {
					t.Fatal(err)
				}
				for _, mark := range append(marks, "eyJ", s.Creds().JWT.ClientID, s.Creds().JWT.KeyID) {
					if strings.Contains(string(data), mark) {
						t.Errorf("%s has %.20q", f.Name(), mark)
					}
				}
			}
		})
	}
}

// foreignAccount is a file that looks like a person's own, with a key that no emulator made, and what of it may stand in no
// report.
func foreignAccount(t *testing.T) (file string, marks []string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	const email, id = "somebody@another.iam.gserviceaccount.com", "0123456789abcdef0123456789abcdef01234567"
	data, err := json.Marshal(map[string]string{"type": "service_account", "client_email": email, "private_key_id": id, "token_uri": "https://oauth2.vendor.invalid/token",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	if err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(t.TempDir(), "own.json")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return file, []string{email, id, fmt.Sprintf("%x", key.N.Bytes()[:8])}
}
