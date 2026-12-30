package kit

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/kit/auth"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

func TestMain(m *testing.M) { offline.Main(m) }

type lines struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lines) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *lines) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func TestRunMain(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	creds, stderr, done := filepath.Join(t.TempDir(), "new", "creds.json"), new(lines), make(chan int, 1)
	flags := flag.NewFlagSet("emulator", flag.ContinueOnError)
	own := flags.String("own", "", "a flag of the emulator")
	go func() {
		done <- run(ctx, flags, []string{"--listen", "127.0.0.1:0", "--creds-out", creds, "--clock", "2030-01-01T00:00:00Z", "--own", "x", "--log-level", "debug"}, contractWith(t, nil), func(s *Server) {
			if *own == "x" {
				s.Handle("orgs/get", getOrg)
				s.Handle("teams/list", func(*Request) (*Response, error) { return nil, errors.New("no hahaha") })
			}
		}, stderr)
	}()
	address := regexp.MustCompile(`http://127\.0\.0\.1:\d+`)
	for deadline := time.Now().Add(10 * time.Second); !address.MatchString(stderr.String()) && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	resp, err := http.Get(address.FindString(stderr.String()) + "/_emu/info")
	if err != nil {
		t.Fatalf("%v, %s", err, stderr)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	data, err := os.ReadFile(creds)
	if err != nil || !strings.Contains(string(data), "emu_") {
		t.Errorf("the credentials are not there: %v", err)
	}
	req, err := http.NewRequest(http.MethodGet, address.FindString(stderr.String())+"/orgs/example-org/teams", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+regexp.MustCompile(`emu_\w+`).FindString(string(data)))
	if resp, err = http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	}
	if _ = resp.Body.Close(); !strings.Contains(stderr.String(), "fails: no hahaha") {
		t.Errorf("debug does not show the error of a handler: %d, %s", resp.StatusCode, stderr)
	}
	if !strings.Contains(string(body), `"orgs/get"`) || !strings.Contains(stderr.String(), "4 operations have no handler") {
		t.Errorf("got %s and %s", body, stderr)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Errorf("exit code %d", code)
	}
}

func TestRunMainRefuses(t *testing.T) {
	for want, args := range map[string][]string{
		"--clock must be a time":  {"--clock", "noon"},
		`unexpected argument "x"`: {"x"},
		"no log level":            {"--log-level", "loud"},
		"not defined: -nope":      {"--nope"},
		"scenarios/none.yaml: file does not exist. Its scenarios are built into it, so build it again after you write one": {"--scenario", "none"},
		"scenarios/../harness.yaml: ": {"--scenario", "../harness"},
	} {
		stderr, flags := new(lines), flag.NewFlagSet("emulator", flag.ContinueOnError)
		flags.SetOutput(stderr)
		args = append([]string{"--creds-out", filepath.Join(t.TempDir(), "creds.json"), "--listen", "127.0.0.1:0"}, args...)
		if code := run(t.Context(), flags, args, contractWith(t, nil), func(*Server) {}, stderr); code != 2 || !strings.Contains(stderr.String(), strings.TrimSuffix(want, ": ")) {
			t.Errorf("%v: exit code %d and %q, want %q", args, code, stderr, want)
		}
	}
	stderr := new(lines)
	if code := run(t.Context(), flag.NewFlagSet("emulator", flag.ContinueOnError), []string{"--creds-out", filepath.Join(t.TempDir(), "c"), "--listen", "256.0.0.1:1"}, contractWith(t, nil), func(*Server) {}, stderr); code != 3 {
		t.Errorf("an address that cannot be served: exit code %d and %s", code, stderr)
	}
}

// A build can look at its contract files without an address and without credentials.
func TestCheckOnly(t *testing.T) {
	for code, files := range map[int]map[string]string{0: nil, 2: {"spec/rest.json": "{}"}} {
		stderr, creds := new(lines), filepath.Join(t.TempDir(), "creds.json")
		got := run(t.Context(), flag.NewFlagSet("emulator", flag.ContinueOnError), []string{"--check", "--listen", "256.0.0.1:1", "--creds-out", creds}, contractWith(t, files), func(*Server) {}, stderr)
		if _, err := os.Stat(creds); got != code || err == nil || code == 0 && !strings.Contains(stderr.String(), "are right") {
			t.Errorf("exit code %d, want %d, with %s", got, code, stderr)
		}
	}
}

// net/http repeats a length that it cannot read, and a handler can have it from a request.
func TestWhatHTTPItselfSays(t *testing.T) {
	for _, level := range []report.Level{report.Info, report.Warn, report.Debug} {
		log := new(lines)
		s, err := New(contractWith(t, nil), WithLogLevel(level), WithLog(func(line string) { _, _ = log.Write([]byte(line)) }))
		if err != nil {
			t.Fatal(err)
		}
		s.Handle("orgs/get", func(*Request) (*Response, error) {
			return &Response{Status: http.StatusOK, Header: http.Header{"Content-Length": {"hahaha"}}, Body: map[string]any{}}, nil
		})
		ours := httptest.NewUnstartedServer(nil)
		ours.Config = s.HTTP()
		ours.Start()
		req, err := http.NewRequest(http.MethodGet, ours.URL+"/orgs/example-org", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+s.Creds().Token)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
		ours.Close()
		if text := log.String(); !strings.Contains(text, "net/http says: ") || strings.Contains(text, "hahaha") != (level == report.Debug) {
			t.Errorf("%s: %s", level, text)
		}
	}
}

// A folder can have an App's real key in it, and that may be the only copy.
func TestFilesOfOthersStay(t *testing.T) {
	start := func(dir string) (int, string) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		stderr := new(lines)
		stop := func(*Server) { cancel() } // it is registered after the files are written, and serves nothing then
		return run(ctx, flag.NewFlagSet("emulator", flag.ContinueOnError), []string{"--listen", "127.0.0.1:0", "--creds-out", filepath.Join(dir, "creds.json")}, contractWith(t, nil), stop, stderr), stderr.String()
	}
	files := func(dir string) map[string]string {
		out := map[string]string{}
		for _, name := range []string{"app-key.pem", "creds.json"} {
			if data, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
				out[name] = string(data)
			}
		}
		return out
	}
	begin := "-----BEGIN RSA " + "PRIVATE KEY-----"
	for name, theirs := range map[string]map[string]string{
		"a key":                    {"app-key.pem": begin + "\ntheirs\n"},
		"credentials":              {"creds.json": `{"type": "service_account"}`},
		"a token of somebody else": {"creds.json": `{"token": "theirs", "bearer": "theirs", "app": {"id": 1, "installationId": 1, "keyFile": "app-key.pem"}}`},
		"both":                     {"app-key.pem": begin + "\ntheirs\n", "creds.json": "theirs"},
	} {
		dir := t.TempDir()
		for file, text := range theirs {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		code, stderr := start(dir)
		if got := files(dir); code != 2 || !maps.Equal(got, theirs) {
			t.Errorf("%s: exit code %d, and the files are %v", name, code, slices.Sorted(maps.Keys(got)))
		}
		if !strings.Contains(stderr, "does not replace it") || !strings.Contains(stderr, "--creds-out") || strings.Contains(stderr, "theirs") {
			t.Errorf("%s: it says %q", name, stderr)
		}
	}
	dir := t.TempDir()
	if code, stderr := start(dir); code != 0 {
		t.Fatalf("exit code %d: %s", code, stderr)
	}
	first := files(dir)
	if code, stderr := start(dir); code != 0 || files(dir)["creds.json"] == first["creds.json"] || files(dir)["app-key.pem"] == first["app-key.pem"] {
		t.Errorf("a second start does not replace the files of the first: exit code %d: %s", code, stderr)
	}
	if block, _ := pem.Decode([]byte(first["app-key.pem"])); block == nil {
		t.Error("the key cannot be read")
	}
}

// Whoever waits for creds.json is not to find that of an emulator that ran before. So the old files go before anything
// else is done, also before the contract files are read, and those of somebody else stay.
func TestTheOldFilesGoFirst(t *testing.T) {
	dir := t.TempDir()
	signIn := contract.SignIn{Kinds: []string{contract.AuthJWTBearer}, JWT: &contract.JWTCall{}}
	write := func(name string) {
		t.Helper()
		issuer, err := auth.NewIssuer(signIn)
		if err != nil {
			t.Fatal(err)
		}
		if err := issuer.Write(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	write("creds.json") // with a key alone
	signIn.JWT.CredentialsFile = contract.GoogleServiceAccount
	write("creds.json") // and with the file of Google's libraries
	names := func() (out []string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, one := range entries {
			out = append(out, one.Name())
		}
		return out
	}
	if got := names(); !slices.Equal(got, []string{"app-key.pem", "client-key.pem", "creds.json", "service-account.json"}) {
		t.Fatalf("the test begins with %v", got)
	}
	start := func(args ...string) {
		t.Helper()
		args = append(args, "--listen", "127.0.0.1:0", "--creds-out", filepath.Join(dir, "creds.json"))
		if code := run(t.Context(), flag.NewFlagSet("emulator", flag.ContinueOnError), args, fstest.MapFS{}, func(*Server) {}, io.Discard); code != 2 {
			t.Errorf("exit code %d without contract files", code)
		}
	}
	if start("--check"); len(names()) != 4 {
		t.Errorf("--check, which writes nothing, leaves %v", names())
	}
	if start(); len(names()) != 0 {
		t.Errorf("a start leaves %v", names())
	}
	theirs := []string{"app-key.pem", "client-key.pem", "creds.json", "service-account.json"}
	for _, name := range theirs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(`{"type": "service_account", "client_email": "a@example.com"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if start(); !slices.Equal(names(), theirs) {
		t.Errorf("of the files of somebody else only %v are left", names())
	}
}
