package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
)

const referenceContract = "../../internal/refemu"

// output is a buffer that a running command writes and a test reads.
type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

func TestProxyCommand(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "[]")
	}))
	defer stub.Close()
	for _, tc := range []struct {
		path string
		more []string
		code int
		want string
	}{
		{"/orgs/a/members", nil, 0, "harness: 1 exchanges, and 0 connections that missed the endpoint"},
		{"/orgs/a/sso", nil, 1, "unknown-operation: GET api.github.com/orgs/a/sso, once"},
		{"/orgs/a/sso", []string{"--fail-on", "none"}, 0, ""},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		stderr, done := new(output), make(chan error, 1)
		args := append([]string{"proxy", "--contract", referenceContract, "--upstream", stub.URL, "--out", filepath.Join(t.TempDir(), "out"), "--listen", "127.0.0.1:0", "--forward", "127.0.0.1:0"}, tc.more...)
		go func() { done <- run(args, env{ctx: ctx, stdout: io.Discard, stderr: stderr}) }()
		address := waitFor(t, stderr, regexp.MustCompile(`listens on (http://127\.0\.0\.1:\d+)`))
		req, err := http.NewRequest(http.MethodGet, address+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer emu_x")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		cancel()
		if err := <-done; exitCode(err) != tc.code || !strings.Contains(stderr.String(), tc.want) {
			t.Errorf("%s %v: exit code %d and %q, want %d and %q", tc.path, tc.more, exitCode(err), stderr, tc.code, tc.want)
		}
	}
}

// startCommand runs harness proxy before an address, and gives its own.
func startCommand(t *testing.T, upstream, out string) (address string, stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	stderr, done := new(output), make(chan error, 1)
	args := []string{"proxy", "--contract", referenceContract, "--upstream", upstream, "--out", out, "--listen", "127.0.0.1:0", "--forward", ""}
	go func() { done <- run(args, env{ctx: ctx, stdout: io.Discard, stderr: stderr}) }()
	address = waitFor(t, stderr, regexp.MustCompile(`listens on (http://127\.0\.0\.1:\d+), there is no trap`))
	return address, func() error { cancel(); return <-done }
}

func TestProxyCommandThatCannotWriteItsReports(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	address, stop := startCommand(t, "http://127.0.0.1:1", out)
	if err := os.RemoveAll(out); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(address + "/_emu/info") // refused here, and so an unknown operation
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if err := stop(); exitCode(err) != 3 || !strings.Contains(err.Error(), "the reports are not complete") {
		t.Errorf("exit code %d and %v", exitCode(err), err)
	}
}

// Every report was written, and only the word that the run is complete cannot be.
func TestProxyCommandThatCannotWriteTheStateOfItsRun(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	_, stop := startCommand(t, "http://127.0.0.1:1", out)
	state := filepath.Join(out, contract.StateFile)
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(state, "in the way"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := stop(); exitCode(err) != 3 || !strings.Contains(err.Error(), contract.StateFile) {
		t.Errorf("exit code %d and %v", exitCode(err), err)
	}
}

// A proxy that never served leaves nothing that could pass as a run.
func TestReportsOfAProxyThatDidNotStart(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	if code, _, stderr := harness("proxy", "--contract", referenceContract, "--upstream", "http://8.8.8.8:80", "--out", out); code != 2 {
		t.Errorf("exit code %d and %q", code, stderr)
	}
	if code, _, stderr := harness("report", "gate", "--out", out); code != 2 || !strings.Contains(stderr, "has no report of a run") {
		t.Errorf("the gate after it: exit code %d and %q", code, stderr)
	}
}

// The file for the certificates can be somebody's own, by its default name in --out and by --ca-out.
func TestTheCertificatesOfOthersStay(t *testing.T) {
	theirs := "-----BEGIN CERTIFICATE-----\ntheirs\n"
	refused := func(name string, args ...string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(theirs), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := harness(append([]string{"proxy", "--contract", referenceContract, "--upstream", "http://127.0.0.1:1", "--mode", "forward", "--forward", "127.0.0.1:0"}, args...)...)
		got, _ := os.ReadFile(name)
		if code != 2 || !strings.Contains(stderr, "does not replace it. Give another place with --ca-out") || string(got) != theirs {
			t.Errorf("%s: exit code %d with %s, and the file has %q", name, code, stderr, got)
		}
	}
	out, other := t.TempDir(), t.TempDir()
	refused(filepath.Join(out, "ca.pem"), "--out", out)
	refused(filepath.Join(other, "mine.pem"), "--out", filepath.Join(t.TempDir(), "out"), "--ca-out", filepath.Join(other, "mine.pem"))
	if entries, _ := os.ReadDir(out); len(entries) != 1 {
		t.Errorf("reports of a run that did not start are left: %v", entries)
	}
}

func TestProxyCommandInForwardMode(t *testing.T) {
	roots := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(roots, []byte("# the roots of this machine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	stderr, done, out := new(output), make(chan error, 1), filepath.Join(t.TempDir(), "out")
	args := []string{"proxy", "--contract", referenceContract, "--upstream", "http://127.0.0.1:1", "--out", out, "--mode", "forward", "--listen", "127.0.0.1:0", "--forward", "127.0.0.1:0"}
	go func() {
		done <- run(args, env{ctx: ctx, environ: []string{"SSL_CERT_FILE=" + roots}, stdout: io.Discard, stderr: stderr})
	}()
	address := waitFor(t, stderr, regexp.MustCompile(`HTTPS_PROXY is (http://127\.0\.0\.1:\d+)`))
	conn, err := net.Dial("tcp", strings.TrimPrefix(address, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if answer, err := io.ReadAll(conn); err != nil || !strings.HasPrefix(string(answer), "HTTP/1.1 403") {
		t.Errorf("a host that is not mapped: %q, %v", answer, err)
	}
	_ = conn.Close()
	ca, err := os.ReadFile(filepath.Join(out, "ca.pem"))
	if err != nil || !strings.HasPrefix(string(ca), files.Mark+"# the roots of this machine\n-----BEGIN CERTIFICATE") {
		t.Errorf("ca.pem is %.80q, %v", ca, err)
	}
	cancel()
	if err := <-done; exitCode(err) != 1 || !strings.Contains(stderr.String(), "run.escape: example.com:443, once") {
		t.Errorf("exit code %d and %q", exitCode(err), stderr)
	}
}

func waitFor(t *testing.T, o *output, pattern *regexp.Regexp) string {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if m := pattern.FindStringSubmatch(o.String()); m != nil {
			return m[1]
		}
	}
	t.Fatalf("no %s in %q", pattern, o)
	return ""
}

func TestProxyCommandWithAnUpstreamThatIsNoHost(t *testing.T) {
	code, _, stderr := harness("proxy", "--contract", referenceContract, "--upstream", "http://emulator.invalid:1", "--out", filepath.Join(t.TempDir(), "out"))
	if code != 3 || !strings.Contains(stderr, "emulator.invalid:1 cannot be resolved") {
		t.Errorf("exit code %d and %q", code, stderr)
	}
}

func TestProxyCommandRefuses(t *testing.T) {
	out := func() string { return filepath.Join(t.TempDir(), "out") }
	for want, args := range map[string][]string{
		"--upstream is required":           {"--contract", referenceContract, "--out", out()},
		"file does not exist":              {"--contract", t.TempDir(), "--upstream", "http://127.0.0.1:1", "--out", out()},
		"is not on this machine":           {"--contract", referenceContract, "--upstream", "http://10.0.0.1:1", "--out", out()},
		"the mode is endpoint, or forward": {"--contract", referenceContract, "--upstream", "http://127.0.0.1:1", "--out", out(), "--mode", "x"},
		`"x" is no verdict`:                {"--contract", referenceContract, "--upstream", "http://127.0.0.1:1", "--out", out(), "--fail-on", "x"},
	} {
		if code, _, stderr := harness(append([]string{"proxy"}, args...)...); code != 2 || !strings.Contains(stderr, want) && !strings.Contains(stderr, "no such file") {
			t.Errorf("%v: exit code %d and %q, want %q", args, code, stderr, want)
		}
	}
}
