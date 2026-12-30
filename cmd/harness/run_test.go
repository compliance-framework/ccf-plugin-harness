package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	only "github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

// The test binary is also the client that harness run starts. The first word says what it does.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "client" {
		os.Exit(testClient(os.Args[2], os.Args[3:]))
	}
	if len(os.Args) > 2 && os.Args[1] == "harness" { // the command itself, for a test that sends it a signal
		err := run(os.Args[2:], env{environ: os.Environ(), stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(exitCode(err))
	}
	only.Main(m)
}

func testClient(what string, args []string) int {
	switch what {
	case "hold": // sends the start of some evidence to the address, says so by closing its output, and leaves its caller's group
		at, err := url.Parse(args[0])
		if err != nil {
			return 9
		}
		conn, err := net.Dial("tcp", at.Host)
		if err != nil {
			return 9
		}
		_, _ = fmt.Fprintf(conn, "POST %s/api/evidence HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 99\r\n\r\n", at.Path)
		_, _ = conn.Read(make([]byte, 1)) // the receiver reads the body now
		_, _ = syscall.Setsid()
		_, _ = os.Stdout.Close(), os.Stderr.Close()
		_, _ = io.Copy(io.Discard, conn)
		return 0
	case "get": // the address, after the variables in it are filled in, and the token
		req, err := http.NewRequest(http.MethodGet, os.ExpandEnv(args[0]), nil)
		if err != nil {
			return 9
		}
		req.Header.Set("Authorization", "Bearer "+os.ExpandEnv(args[1]))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fmt.Println(err)
			return 7
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		fmt.Printf("%d %s", resp.StatusCode, body)
		if resp.StatusCode != http.StatusOK {
			return 7
		}
	case "teams": // the token; asks GraphQL, and does not look at what the answer has
		req, err := http.NewRequest(http.MethodPost, os.Getenv("EMU_GRAPHQL_URL"), strings.NewReader(`{"query": "{ organization(login: \"example-org\") { teams(first: 9) { nodes { slug } } } }"}`))
		if err != nil {
			return 9
		}
		req.Header.Set("Authorization", "Bearer "+os.ExpandEnv(args[0]))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 7
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	case "give-up": // the address; a plugin that gets over an answer that does not come
		// Its patience begins when the request is sent. On a busy machine the TLS before it can take longer than that.
		ctx, giveUp := context.WithCancel(context.Background())
		defer giveUp()
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { time.AfterFunc(300*time.Millisecond, giveUp) }})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, os.ExpandEnv(args[0]), nil)
		if err != nil {
			return 9
		}
		req.Header.Set("Authorization", "Bearer "+os.Getenv("EMU_TOKEN"))
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
			return 7
		}
	case "client-credentials": // the addresses of the token and of the API, with variables in them, and the secret
		return getWithClientCredentials(os.ExpandEnv(args[0]), os.ExpandEnv(args[1]), os.ExpandEnv(args[2]))
	case "crates": // the address, and how
		if err := readCrates(os.ExpandEnv(args[0]), args[1]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 7
		}
	case "metadata": // as the library asks, with a transport that has no proxy
		req, err := http.NewRequest(http.MethodGet, "http://"+os.Getenv("GCE_METADATA_HOST")+"/computeMetadata/v1/instance/service-accounts/default/token", nil)
		if err != nil {
			return 9
		}
		req.Header.Set("Metadata-Flavor", "Google")
		resp, err := (&http.Transport{}).RoundTrip(req)
		if err != nil {
			return 9
		}
		_ = resp.Body.Close()
		fmt.Print(resp.StatusCode)
	case "signed-jwt": // the use of the JWT, and the address of the API
		return getWithSignedJWT(args[0], os.ExpandEnv(args[1]))
	case "send-all": // a file with calls, and how to sign in
		return sendAll(args[0], args[1])
	case "env":
		fmt.Println(strings.Join(os.Environ(), "\n"))
	}
	return 0
}

const testToken = "emu_TokenTokenTokenTokenTokenToken01"

// stubEmulator answers everything with an empty list, and writes its credentials to a file.
func stubEmulator(t *testing.T) (address, creds string) {
	t.Helper()
	folder, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == contract.InfoPath {
			_, _ = fmt.Fprintf(w, `{"contract": 1, "scopeSha256": %q, "lockSha256": %q}`, folder.ScopeSHA256, folder.LockSHA256)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/orgs/slow/") {
			select {
			case <-r.Context().Done():
			case <-time.After(20 * time.Second):
			}
		}
		_, _ = io.WriteString(w, "[]")
	}))
	t.Cleanup(server.Close)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, data := range map[string][]byte{
		"creds.json": fmt.Appendf(nil, `{"token": %q, "bearer": "emu_BearerBearerBearerBearer02", "app": {"id": 1001, "installationId": 2001, "keyFile": "key"}}`, testToken),
		"key":        pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return server.URL, filepath.Join(dir, "creds.json")
}

type result struct {
	code           int
	stdout, stderr string
	out            string // the folder with the reports
}

// harnessRun starts harness run before a stub. flags come before the command.
func harnessRun(t *testing.T, flags []string, command ...string) result {
	t.Helper()
	return harnessRunWithin(t, 0, flags, command...)
}

// harnessRunWithin has a patience of its own for an emulator that does not answer.
func harnessRunWithin(t *testing.T, patience time.Duration, flags []string, command ...string) result {
	t.Helper()
	address, creds := stubEmulator(t)
	r := result{out: filepath.Join(t.TempDir(), "out")}
	args := []string{"run", "--contract", referenceContract, "--upstream", address, "--creds", creds, "--out", r.out}
	args = append(append(args, flags...), "--")
	var stdout, stderr output
	err := run(append(args, command...), env{environ: append(os.Environ(), "MY_API_KEY=x", "OTHER_TOKEN=y", "EMU_URL=old"), stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr, patience: patience})
	if err != nil {
		_, _ = fmt.Fprint(&stderr, err)
	}
	r.code, r.stdout, r.stderr = exitCode(err), stdout.String(), stderr.String()
	return r
}

func client(t *testing.T, args ...string) []string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return append([]string{self, "client"}, args...)
}

func readRun(t *testing.T, r result) contract.Run {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(r.out, contract.RunFile))
	if err != nil {
		t.Fatal(err)
	}
	run, err := contract.ParseRun(contract.RunFile, data)
	if err != nil {
		t.Fatal(err)
	}
	return *run
}

const vendor, ours = "https://api.github.com/orgs/a/members", "${EMU_URL}orgs/a/members"

func TestRun(t *testing.T) {
	t.Parallel()
	foreign := "Token-From-Elsewhere-0123456789"
	for _, tc := range []struct {
		name    string
		flags   []string
		command []string
		code    int
		stdout  string
		stderr  []string
		gate    string
		exit    int // the command's own
	}{
		{"clean", nil, client(t, "get", ours, "$EMU_TOKEN"), 0, "200 []", nil, "passed", 0},
		{"a violation", nil, client(t, "get", ours+"?role=owner", "$EMU_TOKEN"), 1, "200 []", []string{"request-violation: orgs/list-members"}, "failed", 0},
		{"a violation that is recorded only", []string{"--fail-on", "none"}, client(t, "get", ours+"?role=owner", "$EMU_TOKEN"), 0, "200 []", nil, "passed", 0},
		{"nothing is asked for, and the coverage is", []string{"--coverage", "all"}, []string{"true"}, 1, "", []string{"coverage: orgs/list-members, with use: read, was never exercised", "coverage: apps/create-installation-access-token, with use: auth"}, "failed", 0},
		{"a coverage, and a gate that records only", []string{"--coverage", "read", "--fail-on", "none"}, []string{"true"}, 1, "", []string{"coverage: orgs/list-members, with use: read, was never exercised"}, "failed", 0},
		{"a command that fails", nil, []string{"sh", "-c", "exit 5"}, 4, "", []string{"the gate passed, and sh ended with 5"}, "passed", 5},
		{"a token from elsewhere", nil, client(t, "get", ours, foreign), 1, "401 ", []string{"req.foreign-credential"}, "failed", 7},
		{"a client that ignores the endpoint", nil, client(t, "get", vendor, "$EMU_TOKEN"), 1, "Forbidden", []string{"run.escape: api.github.com:443, once"}, "failed", 7},
		{"the same, under a gate that records only", []string{"--fail-on", "none"}, client(t, "get", vendor, "$EMU_TOKEN"), 1, "Forbidden", []string{"run.escape: api.github.com:443, once"}, "failed", 7},
		{"another host", nil, client(t, "get", "https://example.com/", "x"), 1, "Forbidden", []string{"run.escape: example.com:443, once"}, "failed", 7},
		{"forward mode", []string{"--mode", "forward"}, client(t, "get", vendor, "$EMU_TOKEN"), 0, "200 []", nil, "passed", 0},
		{"another host in forward mode", []string{"--mode", "forward"}, client(t, "get", "https://example.com/", "x"), 1, "Forbidden", []string{"run.escape: example.com:443", "unknown-operation: CONNECT example.com:443"}, "failed", 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.name == "forward mode" {
				needsRoots(t)
			}
			got := harnessRun(t, tc.flags, tc.command...)
			if got.code != tc.code || !strings.Contains(got.stdout, tc.stdout) {
				t.Errorf("exit code %d with %q and %q, want %d with %q", got.code, got.stdout, got.stderr, tc.code, tc.stdout)
			}
			for _, want := range tc.stderr {
				if !strings.Contains(got.stderr, want) {
					t.Errorf("stderr is %q, want %q in it", got.stderr, want)
				}
			}
			run := readRun(t, got)
			coverage := "none"
			if i := slices.Index(tc.flags, "--coverage"); i >= 0 {
				coverage = tc.flags[i+1]
			}
			if run.Coverage != coverage {
				t.Errorf("run.json has the coverage %q, want %q", run.Coverage, coverage)
			}
			if run.Gate != tc.gate || run.ExitCode != tc.exit || (len(run.Reasons) > 0) != (tc.gate == "failed") || strings.Contains(run.Command, "/") {
				t.Errorf("run.json has %+v", run)
			}
			entries, err := os.ReadDir(got.out)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if data, err := os.ReadFile(filepath.Join(got.out, entry.Name())); err != nil || bytes.Contains(data, []byte(foreign)) || bytes.Contains(data, []byte(testToken)) {
					t.Errorf("%s holds a credential, or cannot be read: %v", entry.Name(), err)
				}
			}
		})
	}
}

// A wrong flag is told at once, and not after the wait for an emulator.
func TestRunWithACoverageThatIsNone(t *testing.T) {
	t.Parallel()
	start := time.Now()
	for _, coverage := range []string{"some", ""} {
		code, _, stderr := harness("run", "--contract", referenceContract, "--upstream", "http://127.0.0.1:1", "--creds", filepath.Join(t.TempDir(), "none.json"), "--out", t.TempDir(), "--coverage", coverage, "--", "true")
		if code != 2 || !strings.Contains(stderr, fmt.Sprintf("%q is no coverage; --coverage takes read, all or none", coverage)) || time.Since(start) > 10*time.Second {
			t.Errorf("%q: exit code %d after %v with %s", coverage, code, time.Since(start), stderr)
		}
	}
}

// The emulator takes longer than the run. The command handled that, so the run passes, unless the request itself
// was wrong. Before, such a call was in no report over HTTP/2, and failed the run over HTTP/1.1.
func TestRunWithACommandThatDoesNotWait(t *testing.T) {
	for query, code := range map[string]int{"": 0, "?role=wrong": 1} {
		for mode, address := range map[string]string{"endpoint": "${EMU_URL}", "forward": "https://api.github.com/"} {
			t.Run(mode+query, func(t *testing.T) {
				if mode == "forward" {
					needsRoots(t)
				}
				t.Parallel()
				start := time.Now()
				got := harnessRun(t, []string{"--mode", mode}, client(t, "give-up", address+"orgs/slow/members"+query)...)
				if got.code != code || !strings.Contains(got.stderr, "1 exchanges") || time.Since(start) > 15*time.Second {
					t.Errorf("exit code %d after %v with %s", got.code, time.Since(start), got.stderr)
				}
				if again, _, stderr := harness("report", "gate", "--out", got.out); again != code {
					t.Errorf("the gate again: %d with %s", again, stderr)
				}
			})
		}
	}
}

// needsRoots skips a test whose client has to take its roots from SSL_CERT_FILE, when this Go does not do that.
func needsRoots(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "darwin" && strings.HasPrefix(runtime.Version(), "go1.26") {
		t.Skip("on macOS a client that is built with Go 1.26 does not read SSL_CERT_FILE")
	}
}

// A client that does not read SSL_CERT_FILE, such as one that is built with Go 1.26 on macOS, never gets to
// its request. That is no pass, also when the client gets over it.
func TestRunWithAClientThatDoesNotTrustTheRun(t *testing.T) {
	t.Parallel()
	for end, exit := range map[string]int{"": 7, " || true": 0} {
		command := append([]string{"sh", "-c", `unset SSL_CERT_FILE GODEBUG; "$0" "$@"` + end}, client(t, "get", vendor, "$EMU_TOKEN")...)
		got := harnessRun(t, []string{"--mode", "forward"}, command...)
		if run := readRun(t, got); got.code != 3 || run.Gate != "not-judged" || run.ExitCode != exit {
			t.Errorf("%q: exit code %d with %+v and %s", end, got.code, run, got.stderr)
		}
		_, _, again := harness("report", "gate", "--out", got.out)
		for _, stderr := range []string{got.stderr, again} {
			if !strings.Contains(stderr, "not judged: tls-failed, once") || !strings.Contains(stderr, "only when it is built with Go 1.27 or later") {
				t.Errorf("%q: %s", end, stderr)
			}
		}
	}
}

func TestRunWithCurl(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("there is no curl")
	}
	call := func(address string) []string {
		return []string{"sh", "-c", `curl -sS --cacert "$SSL_CERT_FILE" -H "Authorization: Bearer $EMU_TOKEN" "` + address + `"`}
	}
	if got := harnessRun(t, []string{"--mode", "forward"}, call(vendor)...); got.code != 0 || got.stdout != "[]" {
		t.Errorf("forward mode: %+v", got)
	}
	if got := harnessRun(t, nil, call("${EMU_URL%/}/orgs/a/members")...); got.code != 0 || got.stdout != "[]" {
		t.Errorf("endpoint mode: %+v", got)
	}
	if got := harnessRun(t, nil, call(vendor)...); got.code != 1 || !strings.Contains(got.stderr, "run.escape: api.github.com:443, once") {
		t.Errorf("a missed endpoint: %+v", got)
	}
}

func TestRunEnvironment(t *testing.T) {
	t.Parallel()
	got := harnessRun(t, []string{"--keep-env", "OTHER_TOKEN"}, client(t, "env")...)
	vars := map[string]string{}
	for line := range strings.Lines(got.stdout) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		if _, twice := vars[name]; twice {
			t.Errorf("%s is there twice", name)
		}
		vars[name] = value
	}
	forward := vars["HTTPS_PROXY"]
	for name, want := range map[string]string{
		"HTTP_PROXY": forward, "ALL_PROXY": forward, "https_proxy": forward, "http_proxy": forward, "all_proxy": forward,
		"NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1", "GOPROXY": "off",
		"EMU_TOKEN": testToken, "EMU_APP_ID": "1001", "EMU_INSTALLATION_ID": "2001",
		"EMU_GRAPHQL_URL": strings.TrimSuffix(vars["EMU_URL"], "/") + "/graphql",
		"MY_API_KEY":      "", "OTHER_TOKEN": "y",
	} {
		if vars[name] != want {
			t.Errorf("%s is %q, want %q", name, vars[name], want)
		}
	}
	if !strings.HasPrefix(vars["EMU_URL"], "http://127.0.0.1:") || !strings.HasSuffix(vars["EMU_URL"], "/") || !strings.HasPrefix(forward, "http://127.0.0.1:") || vars["EMU_URL"] == forward+"/" {
		t.Errorf("EMU_URL is %q and HTTPS_PROXY %q", vars["EMU_URL"], forward)
	}
	for _, name := range []string{"SSL_CERT_FILE", "EMU_APP_KEY_FILE"} {
		if _, err := os.Stat(vars[name]); err != nil || !filepath.IsAbs(vars[name]) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !strings.HasSuffix(vars["GODEBUG"], "x509sslcertoverrideplatform=1") {
		t.Errorf("GODEBUG is %q", vars["GODEBUG"])
	}
}

func TestHoldsCredential(t *testing.T) {
	for name, want := range map[string]bool{
		"GH_TOKEN": true, "GITHUB_TOKEN": true, "github_token": true, "AWS_SECRET_ACCESS_KEY": true, "AWS_PROFILE": true, "GOOGLE_APPLICATION_CREDENTIALS": true,
		"CLIENT_SECRET": true, "SOME_API_KEY": true, "DD_APP_KEY": true, "JIRA_PASSWORD": true, "TOKENS": true, "GITHUB_PAT": true, "MY_PATS": true, "JIRA_PASS": true, "COMPASS_URL": false, "PASSED": false, "OKTA_BEARER": true, "JIRA_COOKIE": true, "DB_CREDS": true, "MFA_OTP": true, "HOME": false, "USER": false, "PATH": false, "MY_AWS_REGION": false,
	} {
		if got := holdsCredential(name); got != want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

// Two runs at the same time do not meet.
func TestTwoRunsAtOnce(t *testing.T) {
	var wg sync.WaitGroup
	results := make([]result, 2)
	for i := range results {
		wg.Go(func() {
			results[i] = harnessRun(t, nil, "sh", "-c", `echo "$EMU_URL $HTTPS_PROXY"; sleep 0.3`)
		})
	}
	wg.Wait()
	ports := strings.Fields(results[0].stdout + results[1].stdout)
	slices.Sort(ports)
	if len(ports) != 4 || len(slices.Compact(ports)) != 4 || results[0].code+results[1].code != 0 {
		t.Errorf("got %+v", results)
	}
}

func TestRunWithAnotherScope(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(referenceContract)); err != nil {
		t.Fatal(err)
	}
	scope, err := readFile(filepath.Join(dir, "scope.json"), contract.ParseScope)
	if err != nil {
		t.Fatal(err)
	}
	scope.Operations = slices.DeleteFunc(scope.Operations, func(op contract.ScopeOperation) bool { return op.ID == "orgs/list-members" })
	data, err := contract.JSON(scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scope.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	got := harnessRun(t, []string{"--contract", dir}, client(t, "get", ours, "$EMU_TOKEN")...)
	if got.code != 1 || !strings.Contains(got.stderr, "unscoped-operation: orgs/list-members, once") || strings.Count(got.stderr, "warning: the emulator has another scope.json than --contract") != 1 {
		t.Errorf("got %+v", got)
	}
}

func TestRunWithoutAnEmulator(t *testing.T) {
	started := filepath.Join(t.TempDir(), "started")
	got := harnessRunWithin(t, 300*time.Millisecond, []string{"--upstream", "http://127.0.0.1:1"}, "touch", started)
	if got.code != 3 || !strings.Contains(got.stderr, "no emulator answers at http://127.0.0.1:1: emulator-unreachable") {
		t.Errorf("got %+v", got)
	}
	if _, err := os.Stat(started); err == nil {
		t.Error("the command was started")
	}
	if code, _, stderr := harness("report", "gate", "--out", got.out); code != 2 || !strings.Contains(stderr, "has no report of a run") {
		t.Errorf("the gate after a run that did not take place: exit code %d and %q", code, stderr)
	}
}

func TestRunWithAnEmulatorOfAnotherContract(t *testing.T) {
	t.Parallel()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"contract": 9, "scopeSha256": 1}`)
	}))
	defer other.Close()
	if got := harnessRun(t, []string{"--upstream", other.URL}, "true"); got.code != 2 || !strings.Contains(got.stderr, "speaks contract 9 and this harness contract 1") {
		t.Errorf("got %+v", got)
	}
}

func TestRunRefuses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		flags, command []string
		want           string
	}{
		{nil, nil, "the command is missing"},
		{nil, []string{"no-such-program-here"}, "cannot be started"},
		{[]string{"--forward", ""}, []string{"true"}, "--forward is empty"},
		{[]string{"--listen", ""}, []string{"true"}, "--listen is empty"},
		{[]string{"--listen", "0.0.0.0:0"}, []string{"true"}, "--listen must be on this machine"},
		{[]string{"--listen", ":0"}, []string{"true"}, "--listen must be on this machine"},
		{[]string{"--forward", "10.0.0.1:0"}, []string{"true"}, "--forward must be on this machine"},
		{[]string{"--forward", "127.0.0.1"}, []string{"true"}, "--forward must be on this machine"},
	} {
		got := harnessRun(t, tc.flags, tc.command...)
		if got.code != 2 || !strings.Contains(got.stderr, tc.want) {
			t.Errorf("%v %v: got %+v, want %q", tc.flags, tc.command, got, tc.want)
		}
		if _, err := os.Stat(got.out); err == nil {
			t.Errorf("%v %v: there are reports", tc.flags, tc.command)
		}
	}
	if got := harnessRun(t, []string{"--listen", "localhost:0"}, client(t, "get", ours, "$EMU_TOKEN")...); got.code != 0 {
		t.Errorf("localhost: got %+v", got)
	}
}

func TestEnvironWantsATrap(t *testing.T) {
	address, _ := stubEmulator(t)
	e := env{stderr: io.Discard}
	s, err := e.startProxy(t.Context(), proxyFlags{contract: referenceContract, upstream: address, out: filepath.Join(t.TempDir(), "out"), failOn: "bar", listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.abandon() }()
	if got, err := s.environ(nil, nil); err == nil {
		t.Errorf("got %q", got)
	}
}

// Without --creds the command has no credentials of the emulator, and none of an earlier run either.
func TestRunWithoutCredentials(t *testing.T) {
	t.Setenv("EMU_TOKEN", "emu_OldOldOldOldOldOldOldOldOld")
	t.Setenv("EMU_APP_KEY_FILE", "/old")
	t.Setenv("EMU_APP_ID", "7") // whose name speaks of no credential
	got := harnessRun(t, []string{"--creds", ""}, client(t, "env")...)
	if got.code != 0 || strings.Contains(got.stdout, "EMU_TOKEN") || strings.Contains(got.stdout, "EMU_APP") || strings.Count(got.stdout, "EMU_URL=") != 1 {
		t.Errorf("got %+v", got)
	}
}

func TestRunOfACommandThatDoesNotStart(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(file, []byte("\x00 this is no program"), 0o755); err != nil {
		t.Fatal(err)
	}
	got := harnessRun(t, nil, file)
	if run := readRun(t, got); got.code != 3 || run.ExitCode != -1 || run.Gate != "not-judged" || !strings.Contains(got.stderr, "program did not start") {
		t.Errorf("got %+v with %+v", got, run)
	}
	if code, _, stderr := harness("report", "gate", "--out", got.out); code != 3 {
		t.Errorf("the gate after it gives %d and %q", code, stderr)
	}
	// One that ran, failed and ended by itself is judged.
	got = harnessRun(t, nil, "sh", "-c", "exit 5")
	if run := readRun(t, got); got.code != 4 || run.ExitCode != 5 || run.Gate != "passed" {
		t.Errorf("got %+v with %+v", got, run)
	}
	if code, _, stderr := harness("report", "gate", "--out", got.out); code != 0 {
		t.Errorf("the gate after it gives %d and %q", code, stderr)
	}
}

// alive tells whether a process that a test started still runs.
func alive(t *testing.T, pidFile string) bool {
	t.Helper()
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	// In a container whose first process does not wait for others, one that has ended stays in the list.
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err == nil && strings.Contains(string(stat), ") Z ") {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}

func TestNothingOutlivesARun(t *testing.T) {
	t.Parallel()
	for name, script := range map[string]string{
		"a child that goes on":     `sleep 60 & echo $! > "$0"`,
		"one that ignores SIGTERM": `sh -c 'trap "" TERM; echo $$ > "$0"; while :; do sleep 1; done' "$0" & while ! [ -s "$0" ]; do sleep 0.05; done`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			file := filepath.Join(t.TempDir(), "pid")
			if got := harnessRun(t, nil, "sh", "-c", script, file); got.code != 0 {
				t.Errorf("%s: got %+v", name, got)
			}
			for deadline := time.Now().Add(3 * time.Second); alive(t, file); time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Errorf("%s: it still runs", name)
					return
				}
			}
		})
	}
}

// A signal to the harness ends the command and what it started, and what there is of the run is not judged.
func TestASignalToTheHarness(t *testing.T) {
	address, creds := stubEmulator(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const wait = `sleep 60 & echo $! > "$PID_FILE"; wait; sleep 60`
	const loop = `sleep 60 & echo $! > "$PID_FILE"; while :; do sleep 0.1; done` // a shell can miss a signal that comes just before wait
	for _, tc := range []struct {
		sent   syscall.Signal
		script string
		code   int // that the command gives when it is stopped
	}{{syscall.SIGTERM, wait, -1}, {syscall.SIGINT, wait, -1}, {syscall.SIGTERM, "trap 'exit 5' TERM; " + loop, 5}, {syscall.SIGTERM, "trap 'exit 0' TERM; " + loop, 0}} {
		sent := tc.sent
		file, out := filepath.Join(t.TempDir(), "pid"), filepath.Join(t.TempDir(), "out")
		cmd := exec.Command(self, "harness", "run", "--contract", referenceContract, "--upstream", address, "--creds", creds, "--out", out, "--",
			"sh", "-c", tc.script)
		var stderr bytes.Buffer
		cmd.Env, cmd.Stderr = append(os.Environ(), "PID_FILE="+file), &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if data, _ := os.ReadFile(file); strings.HasSuffix(string(data), "\n") {
				break
			}
			if time.Now().After(deadline) {
				_ = cmd.Process.Kill()
				t.Fatal("the command does not start")
			}
		}
		if err := cmd.Process.Signal(sent); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
		if code := cmd.ProcessState.ExitCode(); code != 3 || readRun(t, result{out: out}).ExitCode != tc.code || readRun(t, result{out: out}).Gate != "not-judged" {
			t.Errorf("%v, %s: exit code %d, and run.json has %+v", sent, tc.script, code, readRun(t, result{out: out}))
		}
		if text := stderr.String(); !strings.Contains(text, "sh was stopped") || strings.Contains(text, "did not start") {
			t.Errorf("%v, %s: the harness says %q", sent, tc.script, text)
		}
		if alive(t, file) {
			t.Errorf("%v: what the command started still runs", sent)
		}
		if code, _, stderr := harness("report", "gate", "--out", out); code != 3 {
			t.Errorf("%v: the gate gives %d and %q", sent, code, stderr)
		}
	}
}

// The whole plan judges, and the folder's scope is not read. This plan has operations that the reference
// contract does not pin, which is a mistake that is named.
func TestRunWithAManifest(t *testing.T) {
	t.Parallel()
	got := harnessRun(t, []string{"--manifest", examplePlan}, "true")
	if got.code != 2 || !strings.Contains(got.stderr, "spec/rest.json: does not have code-security/get-default-configurations, which is in the scope") {
		t.Errorf("got %+v", got)
	}
}

// A plan that fits the contract. That the emulator has another scope is no surprise then, and no warning.
func TestRunWithAManifestThatFits(t *testing.T) {
	t.Parallel()
	text, err := os.ReadFile(examplePlan)
	if err != nil {
		t.Fatal(err)
	}
	var kept strings.Builder
	skip := false
	for line := range strings.Lines(string(text)) {
		word := strings.TrimSpace(line)
		if strings.HasPrefix(word, "- ") || !strings.HasPrefix(line, "      ") {
			skip = strings.HasPrefix(word, "- id: graphql") || strings.HasPrefix(word, "- id: Query.") || strings.Contains(word, "code-security/") || strings.Contains(word, "[Query.")
		}
		if !skip {
			kept.WriteString(line)
		}
	}
	plan := filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(plan, []byte(kept.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := harnessRun(t, []string{"--manifest", plan}, client(t, "get", ours, "$EMU_TOKEN")...); got.code != 0 || strings.Contains(got.stderr, "warning") {
		t.Errorf("got %+v", got)
	}
}

// fileProxy is a module proxy in a folder, with one module.
func fileProxy(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	versions := filepath.Join(dir, "example.com", "dep", "@v")
	if err := os.MkdirAll(versions, 0o755); err != nil {
		t.Fatal(err)
	}
	const mod = "module example.com/dep\n\ngo 1.26\n"
	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	for name, text := range map[string]string{"go.mod": mod, "dep.go": "package dep\n\nconst Name = \"dep\"\n"} {
		w, err := z.Create("example.com/dep@v1.0.0/" + name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, text)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"list": []byte("v1.0.0\n"), "v1.0.0.info": []byte(`{"Version": "v1.0.0"}`), "v1.0.0.mod": []byte(mod), "v1.0.0.zip": archive.Bytes()} {
		if err := os.WriteFile(filepath.Join(versions, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return "file://" + dir
}

// Go commands get their modules before the network is closed to them.
func TestRunOfAGoCommand(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"go.mod":    "module example.com/x\n\ngo 1.26\n\nrequire example.com/dep v1.0.0\n",
		"x_test.go": "package x\n\nimport (\n\t\"testing\"\n\n\t\"example.com/dep\"\n)\n\nfunc TestX(t *testing.T) { t.Log(dep.Name) }\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GOPROXY", fileProxy(t))
	t.Setenv("GOMODCACHE", t.TempDir())
	t.Setenv("GOFLAGS", "-mod=mod -modcacherw")
	t.Setenv("GOSUMDB", "off")
	if got := harnessRun(t, nil, "go", "-C", dir, "test", "./..."); got.code != 0 || !strings.Contains(got.stdout, "ok") || strings.Contains(got.stderr, "warning") {
		t.Errorf("got %+v", got)
	}
}
