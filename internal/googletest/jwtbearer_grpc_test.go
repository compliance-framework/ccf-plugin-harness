package googletest

import (
	"context"
	"errors"
	"io/fs"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/grpctransport"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/client"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

const withAudience = "bearer, with an aud" // as the generated clients do it that name no scope

// ownJWT is what the reference contract says of a client with a key.
var ownJWT = regexp.MustCompile(`(?m)^jwtBearer:\n(  .*\n)+`)

// depot is the reference contract for gRPC with a client that signs in by another kind of auth.
func depot(t *testing.T, kind, own string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, refgrpc.Contract); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(string) string{
		"scope.json": func(s string) string {
			return strings.Replace(s, `"auth": ["bearer", "jwt-bearer"]`, `"auth": ["`+kind+`"]`, 1)
		},
		"harness.yaml": func(s string) string { return ownJWT.ReplaceAllString(s, "") + own + "\n" },
	} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(change(string(data))), 0o600); err != nil { //nolint:gosec // a folder of the test
			t.Fatal(err)
		}
	}
	return dir
}

// The test's own program is the client when TEST_USE says so: by Google's dialer, with TLS, as the generated clients do it.
func TestGRPCClient(t *testing.T) {
	use := os.Getenv("TEST_USE")
	if use == "" {
		t.Skip("this is the command of TestSignInOverGRPC")
	}
	for _, name := range []string{"HTTPS_PROXY", "https_proxy"} { // offline has set another in this process
		t.Setenv(name, os.Getenv("TEST_PROXY"))
	}
	o := &credentials.DetectOptions{Scopes: []string{scope}, UseSelfSignedJWT: use != contract.JWTForGrant}
	if use == withAudience {
		o.Scopes, o.Audience = nil, "https://depot.example.com/"
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	dial := &grpctransport.Options{Endpoint: os.Getenv("TEST_API"), DetectOpts: o, DisableTelemetry: true}
	if use == contract.AuthAPIKey {
		dial.DetectOpts, dial.APIKey = nil, os.Getenv("TEST_KEY")
	}
	pool, err := grpctransport.Dial(ctx, true, dial)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close() }()
	c, err := client.New(pool)
	if err != nil {
		t.Fatal(err)
	}
	_, one := c.Call(ctx, "GetCrate", client.Object{"name": "depots/north/crates/open"})
	events, all := c.Stream(ctx, "WatchCrates", client.Object{"parent": "depots/north"})
	if err := errors.Join(one, all); err != nil || len(events) == 0 {
		t.Errorf("%d events, %v", len(events), err)
	}
}

func TestSignInOverGRPC(t *testing.T) {
	command := harness(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, creds := depot(t, contract.AuthJWTBearer, "jwtBearer: "+google), filepath.Join(t.TempDir(), "creds.json")
	s, emulator := startDepot(t, dir, creds)
	foreign, marks := foreignAccount(t)
	marks = append(marks, "eyJ", s.Creds().JWT.ClientID, s.Creds().JWT.KeyID)
	for mode, address := range map[string]string{"endpoint": `"${EMU_URL#http://}"`, "forward": "depot.example.com:443"} {
		for use, tokens := range map[string]int{contract.JWTAsToken: 0, withAudience: 0, contract.JWTForGrant: 1} {
			for _, file := range []string{"", foreign} {
				name := mode + ", " + use
				if file != "" {
					name += ", another key"
				}
				t.Run(name, func(t *testing.T) {
					temp, out := t.TempDir(), filepath.Join(t.TempDir(), "out")
					script := `TEST_API=` + address + `; export TEST_API="${TEST_API%/}" TEST_PROXY="$HTTPS_PROXY"; `
					if file != "" {
						script += `export GOOGLE_APPLICATION_CREDENTIALS='` + file + `'; `
					}
					cmd := exec.CommandContext(t.Context(), command, "run", "--contract", dir, "--upstream", emulator.URL, "--creds", creds, "--out", out, "--mode", mode, "--log-level", "debug", "--", "sh", "-c", script+`exec "$0" -test.run='^TestGRPCClient$'`, self)
					cmd.Env = append(os.Environ(), "TMPDIR="+temp, "TEST_USE="+use, "GCE_METADATA_HOST=127.0.0.1:1", "GOOGLE_CLOUD_DISABLE_DIRECT_PATH=true")
					text, err := cmd.CombinedOutput()
					// Another file has the vendor's own token address, and in endpoint mode a call there misses the endpoint.
					escapes := file != "" && mode == "endpoint" && use == contract.JWTForGrant
					finding := contract.ReqForeignCredential
					if escapes {
						finding = "run.escape: oauth2.vendor.invalid:443"
					}
					if (err == nil) != (file == "") || file != "" && !strings.Contains(string(text), finding) {
						t.Errorf("%v: %s", err, text)
					}
					records, err := report.Records(out)
					if err != nil || (len(records) == 0) != escapes || file == "" && len(records) != 2+tokens {
						t.Fatalf("%d calls, %v: %s", len(records), err, text)
					}
					for _, r := range records {
						if (r.Verdict == contract.OK) != (file == "") || (r.Request.Auth.Kind == contract.AuthJWTBearer) != (file == "") {
							t.Errorf("%s: %s by %q, %v", r.Op, r.Verdict, r.Request.Auth.Kind, r.Findings)
						}
					}
					if left, err := os.ReadDir(temp); err != nil || len(left) != 0 {
						t.Errorf("there is still %v, %v", left, err)
					}
					holdsNone(t, os.DirFS(out), marks)
				})
			}
		}
	}
}

func startDepot(t *testing.T, dir, creds string) (*kit.Server, *httptest.Server) {
	t.Helper()
	s, err := kit.New(os.DirFS(dir), kit.WithCredsFile(creds))
	if err != nil {
		t.Fatal(err)
	}
	for op, h := range handlers.All() {
		s.Handle(op, h)
	}
	emulator := httptest.NewUnstartedServer(nil)
	emulator.Config = s.HTTP()
	emulator.Start()
	t.Cleanup(emulator.Close)
	return s, emulator
}

// An API key goes in x-goog-api-key, where Google's dialer puts it.
func TestAPIKeyOverGRPC(t *testing.T) {
	command := harness(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, creds := depot(t, contract.AuthAPIKey, ""), filepath.Join(t.TempDir(), "creds.json")
	s, emulator := startDepot(t, dir, creds)
	minted := s.Creds().Keys["X-Goog-Api-Key"]
	if minted == "" {
		t.Fatalf("the keys are for %v", s.Creds().Keys)
	}
	for mode, address := range map[string]string{"endpoint": `"${EMU_URL#http://}"`, "forward": "depot.example.com:443"} {
		for _, key := range []string{minted, "AI" + "zaSomebodyElsesKeyOfAnotherProject000"} {
			out := filepath.Join(t.TempDir(), "out")
			script := `TEST_API=` + address + `; export TEST_API="${TEST_API%/}" TEST_PROXY="$HTTPS_PROXY" TEST_KEY='` + key + `'; exec "$0" -test.run='^TestGRPCClient$'`
			cmd := exec.CommandContext(t.Context(), command, "run", "--contract", dir, "--upstream", emulator.URL, "--creds", creds, "--out", out, "--mode", mode, "--log-level", "debug", "--", "sh", "-c", script, self)
			cmd.Env = append(os.Environ(), "TEST_USE="+contract.AuthAPIKey, "GCE_METADATA_HOST=127.0.0.1:1", "GOOGLE_CLOUD_DISABLE_DIRECT_PATH=true")
			text, err := cmd.CombinedOutput()
			if (err == nil) != (key == minted) || key != minted && !strings.Contains(string(text), contract.ReqForeignCredential) {
				t.Errorf("%s: %v: %s", mode, err, text)
			}
			records, err := report.Records(out)
			if err != nil || len(records) == 0 || (records[0].Verdict == contract.OK) != (key == minted) {
				t.Errorf("%s: %d calls, %v", mode, len(records), err)
			}
			holdsNone(t, os.DirFS(out), []string{key})
		}
	}
}

// holdsNone looks for texts in every file of a run but the certificates, which are in base64.
func holdsNone(t *testing.T, dir fs.FS, marks []string) {
	t.Helper()
	files, err := fs.Glob(dir, "*")
	if err != nil || len(files) < 3 {
		t.Fatalf("%q, %v", files, err)
	}
	for _, name := range files {
		data, err := fs.ReadFile(dir, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, mark := range marks {
			if name != "ca.pem" && strings.Contains(string(data), mark) {
				t.Errorf("%s has %.20q", name, mark)
			}
		}
	}
}
