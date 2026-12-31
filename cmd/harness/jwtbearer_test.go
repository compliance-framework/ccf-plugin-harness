package main

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/forged"
	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	only "github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// getWithSignedJWT is a client that signs a JWT with what the run gave it, and calls the API once: with the JWT itself, or
// with a token that it gets for it.
func getWithSignedJWT(use, api string) int {
	id, keyID, address, file := os.Getenv("EMU_CLIENT_ID"), os.Getenv("EMU_CLIENT_KEY_ID"), os.Getenv("EMU_TOKEN_URL"), os.Getenv("EMU_CLIENT_KEY_FILE")
	account := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")
	data, err := os.ReadFile(file + account)
	if err != nil {
		fmt.Println("no key")
		return 9
	}
	if account != "" {
		var of struct {
			ID      string `json:"client_email"`
			KeyID   string `json:"private_key_id"`
			Key     string `json:"private_key"`
			Address string `json:"token_uri"`
		}
		if err := json.Unmarshal(data, &of); err != nil {
			return 9
		}
		id, keyID, address, data = of.ID, of.KeyID, of.Address, []byte(of.Key)
	}
	block, _ := pem.Decode(data)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return 9
	}
	aud := ""
	if use != "bearer" {
		aud = address
	}
	token, err := jwt.SignClaims(key.(*rsa.PrivateKey), keyID, forged.Good(id, aud, time.Now()))
	if err != nil {
		return 9
	}
	if use != "bearer" {
		resp, err := http.PostForm(address, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {token}})
		if err != nil {
			fmt.Println(err)
			return 7
		}
		defer func() { _ = resp.Body.Close() }()
		var answer struct {
			Token string `json:"access_token"`
			Error string `json:"error"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil || resp.StatusCode != http.StatusOK {
			fmt.Println(resp.StatusCode, answer.Error)
			return 7
		}
		token = answer.Token
	}
	req, err := http.NewRequest(http.MethodGet, api, nil)
	if err != nil {
		return 9
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Println(err)
		return 7
	}
	_ = resp.Body.Close()
	fmt.Print(resp.StatusCode)
	return 0
}

const (
	inAFile  = `{ uses: [bearer, grant], tokenUrl: "https://auth.vendor.invalid/token", credentialsFile: google-service-account }`
	keyAlone = `{ uses: [bearer, grant], tokenUrl: "https://auth.vendor.invalid/token" }`
)

// signedEmulator serves an emulator whose clients sign a JWT.
func signedEmulator(t *testing.T, own string, auth ...string) (dir, address, creds string) {
	t.Helper()
	dir = madeup.Folder(t, madeup.Vendor{Auth: append([]string{contract.AuthJWTBearer}, auth...), Operations: []contract.ScopeOperation{{ID: "listThings"}}, Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
paths: { /things: { get: { operationId: listThings, responses: { "200": { description: ok, content: { application/json: { schema: { type: array, items: { type: object } } } } } } } } }
`, Config: "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\njwtBearer: " + own + "\n"})
	creds = filepath.Join(t.TempDir(), "creds.json")
	s, err := kit.New(os.DirFS(dir), kit.WithCredsFile(creds))
	if err != nil {
		t.Fatal(err)
	}
	s.Handle("listThings", func(*kit.Request) (*kit.Response, error) { return kit.JSON(http.StatusOK, []any{}), nil })
	emulator := httptest.NewServer(s.Handler())
	t.Cleanup(emulator.Close)
	return dir, emulator.URL, creds
}

// Whatever a run makes for its client goes below a folder of the test, and nothing of it is left.
func ownTemp(t *testing.T) (dir string, left func() []string) {
	t.Helper()
	dir = t.TempDir()
	t.Setenv("TMPDIR", dir)
	return dir, func() (out []string) {
		_ = filepath.WalkDir(dir, func(path string, _ fs.DirEntry, _ error) error {
			if path != dir {
				out = append(out, path)
			}
			return nil
		})
		return out
	}
}

func TestRunWithASignedJWT(t *testing.T) {
	const api = "https://api.vendor.invalid/things"
	for form, own := range map[string]string{"a file": inAFile, "a key": keyAlone} {
		dir, emulator, creds := signedEmulator(t, own)
		for name, tc := range map[string]struct {
			mode, use, api string
			records        int
		}{
			"as a bearer":                  {"endpoint", "bearer", "${EMU_URL}things", 1},
			"as a grant":                   {"endpoint", "grant", "${EMU_URL}things", 2},
			"as a bearer, in forward mode": {"forward", "bearer", api, 1},
			"as a grant, in forward mode":  {"forward", "grant", api, 2},
		} {
			t.Run(form+" "+name, func(t *testing.T) {
				if tc.mode == "forward" {
					needsRoots(t)
				}
				_, left := ownTemp(t)
				out := filepath.Join(t.TempDir(), "out")
				var stdout, stderr output
				err := run(append([]string{"run", "--contract", dir, "--upstream", emulator, "--creds", creds, "--out", out, "--mode", tc.mode, "--"}, client(t, "signed-jwt", tc.use, tc.api)...),
					env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr, patience: 300 * time.Millisecond})
				if err != nil || stdout.String() != "200" {
					t.Errorf("%v with %q and %q", err, stdout.String(), stderr.String())
				}
				records, err := report.Records(out)
				if err != nil || len(records) != tc.records || records[0].Request.Auth.Kind != contract.AuthJWTBearer {
					t.Errorf("got %d records, %v", len(records), err)
				}
				for _, r := range records {
					if form == "a file" && r.Mode != tc.mode { // in forward mode the file has the vendor's own token address
						t.Errorf("%s came in by the %s", r.Op, r.Mode)
					}
				}
				if got := left(); got != nil {
					t.Errorf("there is still %q", got)
				}
			})
		}
	}
}

// A client can have another token address than harness.yaml. The report names the setting, but not where there is none.
func TestATokenAddressThatTheFolderDoesNotHave(t *testing.T) {
	needsRoots(t)
	for own, hint := range map[string]string{
		inAFile:              "When the vendor gives out its tokens there, jwtBearer.tokenUrl has to say so: tokens come from ",
		"{ uses: [bearer] }": "",
	} {
		dir, emulator, creds := signedEmulator(t, own)
		var stdout, stderr output
		err := run(append([]string{"run", "--contract", dir, "--upstream", emulator, "--creds", creds, "--out", filepath.Join(t.TempDir(), "out"), "--mode", "forward", "--"}, client(t, "client-credentials", "https://login.vendor.invalid/token", "https://api.vendor.invalid/things", "x")...),
			env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr, patience: 300 * time.Millisecond})
		if text := stdout.String() + stderr.String(); err == nil || !strings.Contains(text, "run.escape: login.vendor.invalid:443, once") || !strings.Contains(text, hint) || hint == "" && strings.Contains(text, "tokenUrl") {
			t.Errorf("%s: %v with %q", own, err, text)
		}
	}
}

// What a command gets, by the form of the client's key, and in a file that nobody else can read.
func TestTheVariablesOfASignedJWT(t *testing.T) {
	value := func(environ, name string) string {
		for line := range strings.Lines(environ) {
			if text, ok := strings.CutPrefix(line, name+"="); ok {
				return strings.TrimSpace(text)
			}
		}
		return ""
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/the/users/own.json")
	t.Setenv("EMU_CREDENTIALS_FILE", "/an/old/one.json")
	temp, left := ownTemp(t)
	const look = `env; ls -ln "$(dirname "$EMU_CREDENTIALS_FILE$EMU_CLIENT_KEY_FILE")"; ls -lnd "$(dirname "$EMU_CREDENTIALS_FILE$EMU_CLIENT_KEY_FILE")"; grep -o '"token_uri": *"[^"]*"' "$EMU_CREDENTIALS_FILE"; true`

	dir, emulator, creds := signedEmulator(t, inAFile)
	got := harnessRunIn(t, dir, emulator, creds, "sh", "-c", look)
	file := value(got, "GOOGLE_APPLICATION_CREDENTIALS")
	if !strings.HasPrefix(file, temp) || filepath.Base(file) != "service-account.json" || value(got, "EMU_CREDENTIALS_FILE") != file || value(got, "EMU_CLIENT_ID")+value(got, "EMU_CLIENT_KEY_FILE")+value(got, "EMU_TOKEN") != "" {
		t.Error("the variables for a file are wrong")
	}
	if !strings.Contains(got, "-rw-------") || !strings.Contains(got, "drwx------") || !strings.Contains(got, `"`+strings.TrimSuffix(value(got, "EMU_URL"), "/")+`/token"`) {
		t.Error("the file can be read by others, or has another token address")
	}
	if there := left(); there != nil {
		t.Errorf("there is still %q", there)
	}

	dir, emulator, creds = signedEmulator(t, keyAlone)
	got = harnessRunIn(t, dir, emulator, creds, "sh", "-c", look)
	if file := value(got, "EMU_CLIENT_KEY_FILE"); file != filepath.Join(filepath.Dir(creds), "client-key.pem") || !strings.HasPrefix(value(got, "EMU_CLIENT_ID"), contract.TokenPrefix) || len(value(got, "EMU_CLIENT_KEY_ID")) != 40 || value(got, "EMU_TOKEN_URL") != value(got, "EMU_URL")+"token" {
		t.Error("the variables for a key are wrong")
	}
	if value(got, "GOOGLE_APPLICATION_CREDENTIALS")+value(got, "EMU_CREDENTIALS_FILE") != "" {
		t.Error("the user's own credentials come through")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(creds), "client-key.pem")); err != nil {
		t.Errorf("the emulator's own file is gone: %v", err)
	}

	dir, emulator, creds = signedEmulator(t, "{ uses: [bearer] }")
	if got = harnessRunIn(t, dir, emulator, creds, "sh", "-c", look); value(got, "EMU_TOKEN_URL") != "" {
		t.Error("there is a token address, and the vendor has none")
	}

	dir, emulator, creds = signedEmulator(t, "{ uses: [bearer] }\noauth2: { tokenUrl: \"https://auth.vendor.invalid/token\" }", contract.AuthOAuth2)
	var stdout output
	err := run([]string{"run", "--contract", dir, "--upstream", emulator, "--creds", creds, "--out", filepath.Join(t.TempDir(), "out"), "--", "true"},
		env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &stdout, stderr: &stdout, patience: 300 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "there is one EMU_CLIENT_ID") {
		t.Errorf("two clients: %v", err)
	}
}

// onWrite is an output that somebody looks behind at every line.
type onWrite func(line string)

func (f onWrite) Write(p []byte) (int, error) { f(string(p)); return len(p), nil }

// The first line that nobody reads can end the harness, so the copy goes before anything is said of the command.
func TestTheCopyGoesBeforeTheFirstLine(t *testing.T) {
	dir, emulator, creds := signedEmulator(t, inAFile)
	broken := filepath.Join(t.TempDir(), "broken")
	if err := os.WriteFile(broken, []byte("#!/no/such/program\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"true", "false", broken} {
		_, left := ownTemp(t)
		lines := 0
		_ = run([]string{"run", "--contract", dir, "--upstream", emulator, "--creds", creds, "--out", filepath.Join(t.TempDir(), "out"), "--", command},
			env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: io.Discard, patience: 300 * time.Millisecond, stderr: onWrite(func(line string) {
				if lines++; left() != nil {
					t.Errorf("%s: there is still %q at %q", command, left(), line)
				}
			})})
		if lines == 0 {
			t.Errorf("%s: nothing is said", command)
		}
	}
}

// Whoever starts a client by hand gets a file that leads to the proxy, and none that leads to the vendor.
func TestTheFileForAClientOfTheProxy(t *testing.T) {
	const vendors = "https://auth.vendor.invalid/token"
	for name, tc := range map[string]struct {
		own  string
		more []string
		want string // the token address; HERE is the proxy, and empty: there is no file
	}{
		"a proxy":                         {inAFile, []string{"--forward", "127.0.0.1:0"}, "HERE/token"},
		"one without a trap":              {inAFile, []string{"--forward", ""}, "HERE/token"},
		"one with another address":        {inAFile, []string{"--forward", "", "--public-url", "https://proxy.invalid:8443/"}, "https://proxy.invalid:8443/token"},
		"forward mode":                    {inAFile, []string{"--forward", "127.0.0.1:0", "--mode", "forward"}, vendors},
		"forward mode, no token address":  {"{ uses: [bearer], credentialsFile: google-service-account }", []string{"--forward", "127.0.0.1:0", "--mode", "forward"}, "HERE"},
		"a client that gets no such file": {keyAlone, []string{"--forward", ""}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir, emulator, creds := signedEmulator(t, tc.own)
			_, left := ownTemp(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stderr, done := new(output), make(chan error, 1)
			args := append([]string{"proxy", "--contract", dir, "--upstream", emulator, "--creds", creds, "--out", filepath.Join(t.TempDir(), "out"), "--listen", "127.0.0.1:0"}, tc.more...)
			go func() { done <- run(args, env{ctx: ctx, stdout: io.Discard, stderr: stderr}) }()
			address := waitFor(t, stderr, regexp.MustCompile(`listens on (http://127\.0\.0\.1:\d+)`))
			if data, err := os.ReadFile(filepath.Join(filepath.Dir(creds), "service-account.json")); tc.want != "" && (err != nil || strings.Contains(string(data), vendors)) {
				t.Errorf("the emulator's own file leads to the vendor: %v", err)
			}
			said := regexp.MustCompile(`file gets (\S+),`).FindStringSubmatch(stderr.String())
			if (said != nil) != (tc.want != "") {
				t.Fatalf("got %s", stderr)
			}
			if own, vendor := strings.Contains(stderr.String(), "has the token address of this proxy."), strings.Contains(stderr.String(), "has the vendor's own token address, "+vendors+", as it is: the client needs HTTPS_PROXY=http://127.0.0.1:"); vendor != (tc.want == vendors) || own != (tc.want != vendors && tc.want != "") {
				t.Errorf("it says %s", stderr)
			}
			if said != nil {
				var file map[string]string
				if data, err := os.ReadFile(said[1]); err != nil || json.Unmarshal(data, &file) != nil || file["token_uri"] != strings.Replace(tc.want, "HERE", address, 1) {
					t.Errorf("the token address is %s, %v", file["token_uri"], err)
				}
			}
			if name == "a proxy" {
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", said[1])
				if code := getWithSignedJWT("grant", address+"/things"); code != 0 {
					t.Errorf("a client with the file ends with %d", code)
				}
			}
			cancel()
			if err := <-done; err != nil || left() != nil {
				t.Errorf("got %v with %s, and %q is left", err, stderr, left())
			}
		})
	}
}

func TestTheFileForAClientOfDev(t *testing.T) {
	_, left := ownTemp(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stderr, done := new(output), make(chan error, 1)
	go func() {
		done <- run([]string{"dev", "--dir", "../../internal/refgrpc", "--emulator", only.Unused(t), "--listen", "127.0.0.1:0", "--forward", "127.0.0.1:0"}, env{ctx: ctx, environ: os.Environ(), stdout: io.Discard, stderr: stderr})
	}()
	untilDevServes(t, stderr, done)
	address := waitFor(t, stderr, regexp.MustCompile(`use (http://127\.0\.0\.1:\d+)/ as the vendor's address`))
	data, err := os.ReadFile(waitFor(t, stderr, regexp.MustCompile(`file gets (\S+),`)))
	if err != nil || !strings.Contains(string(data), `"`+address+`/`) || strings.Contains(string(data), "depot.example.com") {
		t.Errorf("the file does not lead to the proxy: %v", err)
	}
	cancel()
	if err := <-done; err != nil || left() != nil {
		t.Errorf("got %v, and %q is left", err, left())
	}
}

// The copy goes also when the run is interrupted, when the command cannot start, and when it fails.
func TestNoCopyOfTheCredentialsIsLeft(t *testing.T) {
	dir, emulator, creds := signedEmulator(t, inAFile)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(t.TempDir(), "broken")
	if err := os.WriteFile(broken, []byte("#!/no/such/program\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		signal  os.Signal
		command []string
	}{
		"an interrupt":             {os.Interrupt, []string{"sh", "-c", `echo "$GOOGLE_APPLICATION_CREDENTIALS" > "$SEEN.tmp"; mv "$SEEN.tmp" "$SEEN"; sleep 60`}},
		"a request to end":         {syscall.SIGTERM, []string{"sh", "-c", `trap "" INT; echo "$GOOGLE_APPLICATION_CREDENTIALS" > "$SEEN.tmp"; mv "$SEEN.tmp" "$SEEN"; sleep 60`}},
		"a terminal that goes":     {syscall.SIGHUP, []string{"sh", "-c", `echo "$GOOGLE_APPLICATION_CREDENTIALS" > "$SEEN.tmp"; mv "$SEEN.tmp" "$SEEN"; sleep 60`}},
		"a wish for a dump":        {syscall.SIGQUIT, []string{"sh", "-c", `echo "$GOOGLE_APPLICATION_CREDENTIALS" > "$SEEN.tmp"; mv "$SEEN.tmp" "$SEEN"; sleep 60`}},
		"a command that fails":     {nil, []string{"sh", "-c", `echo "$GOOGLE_APPLICATION_CREDENTIALS" > "$SEEN"; exit 3`}},
		"one that does not start":  {nil, []string{broken}},
		"one that writes there":    {nil, []string{"sh", "-c", `echo "$GOOGLE_APPLICATION_CREDENTIALS" > "$SEEN"; cp "$GOOGLE_APPLICATION_CREDENTIALS" "$GOOGLE_APPLICATION_CREDENTIALS.2"`}},
		"one that takes it itself": {nil, []string{"sh", "-c", `echo "$GOOGLE_APPLICATION_CREDENTIALS" > "$SEEN"; rm -r "$(dirname "$GOOGLE_APPLICATION_CREDENTIALS")"`}},
	} {
		t.Run(name, func(t *testing.T) {
			_, left := ownTemp(t)
			seen := filepath.Join(t.TempDir(), "seen")
			cmd := exec.CommandContext(t.Context(), self, append([]string{"harness", "run", "--contract", dir, "--upstream", emulator, "--creds", creds, "--out", filepath.Join(t.TempDir(), "out"), "--"}, tc.command...)...)
			cmd.Env = append(os.Environ(), "SEEN="+seen)
			var out output
			cmd.Stdout, cmd.Stderr = &out, &out
			cmd.WaitDelay = 5 * time.Second // when the harness dies of a signal, its command still has the pipes
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			if tc.signal != nil {
				for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
					if _, err := os.Stat(seen); err == nil {
						break
					}
					if time.Now().After(end) {
						t.Fatalf("the command does not begin: %s", out.String())
					}
				}
				if len(left()) != 2 { // the folder and the file
					t.Errorf("while it runs there is %q", left())
				}
				if err := cmd.Process.Signal(tc.signal); err != nil {
					t.Fatal(err)
				}
			}
			_ = cmd.Wait() // the exit code is the business of other tests
			if got := left(); got != nil {
				t.Errorf("there is still %q\n%s", got, out.String())
			}
			if strings.Contains(out.String(), "still there") {
				t.Error(out.String())
			}
		})
	}
}

// Under nohup a run goes on when the terminal goes away.
func TestARunUnderNohupGoesOn(t *testing.T) {
	dir, emulator, creds := signedEmulator(t, inAFile)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	_, left := ownTemp(t)
	cmd := exec.CommandContext(t.Context(), "sh", "-c", `trap "" HUP; exec "$@"`, "sh", self, "harness", "run", "--contract", dir, "--upstream", emulator, "--creds", creds, "--out", filepath.Join(t.TempDir(), "out"), "--",
		"sh", "-c", `kill -HUP "$PPID"; sleep 0.5; test -s "$GOOGLE_APPLICATION_CREDENTIALS" && echo "it went on"`)
	if out, _ := cmd.CombinedOutput(); !strings.Contains(string(out), "it went on") { // the run is not judged: nobody called
		t.Errorf("%s", out)
	}
	if got := left(); got != nil {
		t.Errorf("there is still %q", got)
	}
}

// When the reader of the output goes away, the harness still ends as it should: with its reports, and without the copy.
func TestARunWhoseOutputNobodyReads(t *testing.T) {
	dir, emulator, creds := signedEmulator(t, inAFile)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	_, left := ownTemp(t)
	out := filepath.Join(t.TempDir(), "out")
	cmd := exec.CommandContext(t.Context(), self, "harness", "run", "--contract", dir, "--upstream", emulator, "--creds", creds, "--out", out, "--", "sleep", "0.3")
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = write, write
	if err := errors.Join(cmd.Start(), write.Close(), read.Close()); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); cmd.ProcessState.ExitCode() < 0 {
		t.Errorf("the harness ended with %v", err)
	}
	if got := left(); got != nil {
		t.Errorf("there is still %q", got)
	}
	if _, err := os.Stat(filepath.Join(out, contract.RunFile)); err != nil {
		t.Error(err)
	}
}

// A client that goes away in the middle of its call sends the harness the same signal, and that is no end of the run.
func TestAClientThatLeavesDoesNotEndTheRun(t *testing.T) {
	ctx, stop := env{}.untilEnded()
	defer stop()
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGPIPE); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
		t.Error("the run ends")
	case <-time.After(100 * time.Millisecond):
	}
}
