package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// untilDevServes waits for harness dev to say its address, or to end. It builds an emulator first, and how long that takes
// depends on the machine and its cache, so there is no time limit but that of go test.
func untilDevServes(t *testing.T, stderr *output, done <-chan error) {
	t.Helper()
	for !strings.Contains(stderr.String(), "ctrl-c ends it") {
		select {
		case err := <-done:
			t.Fatalf("harness dev ended with %v before it served: %s", err, stderr)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func TestDev(t *testing.T) {
	out, address := filepath.Join(t.TempDir(), "out"), freeAddress(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stderr, done := new(output), make(chan error, 1)
	args := []string{"dev", "--dir", referenceContract, "--out", out, "--emulator", address, "--listen", "127.0.0.1:0", "--forward", "127.0.0.1:0", "--log-level", "debug"}
	go func() { done <- run(args, env{ctx: ctx, environ: os.Environ(), stdout: io.Discard, stderr: stderr}) }()
	untilDevServes(t, stderr, done)
	url := waitFor(t, stderr, regexp.MustCompile(`use (http://127\.0\.0\.1:\d+/) as the vendor's address`))
	if want := " and " + url + "graphql for GraphQL, with the credentials in "; !strings.Contains(stderr.String(), want) {
		t.Errorf("the address of GraphQL is not said: %s", stderr)
	}
	file := waitFor(t, stderr, regexp.MustCompile(`credentials in (\S+);`))
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var creds contract.Creds
	if err := json.Unmarshal(data, &creds); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, url+"orgs/example-org/teams", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+creds.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("got %d", resp.StatusCode)
	}
	cancel()
	if err := <-done; err != nil || !strings.Contains(stderr.String(), "1 exchanges") || strings.Contains(stderr.String(), creds.Token) {
		t.Errorf("got %v with %s", err, stderr)
	}
	if !strings.Contains(transcriptOf(t, out), `"path":"/orgs/example-org/teams"`) || !strings.Contains(stderr.String(), "not for sharing") {
		t.Errorf("the reports of debug have no values, or nobody is told that they have: %s", stderr)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("the credentials are still there")
	}
	if conn, err := net.Dial("tcp", address); err == nil {
		_ = conn.Close()
		t.Error("the emulator still runs")
	}
}

func TestDevThatDoesNotStart(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	copied := t.TempDir()
	if err := os.CopyFS(copied, os.DirFS(referenceContract)); err != nil {
		t.Fatal(err)
	}
	for want, args := range map[string][]string{
		"--dir is required":   nil,
		"does not build":      {"--dir", copied}, // it is in no module
		"emulator does not s": {"--dir", referenceContract, "--emulator", taken.Addr().String()},
	} {
		stderr := new(output)
		err := run(append([]string{"dev", "--listen", "127.0.0.1:0", "--forward", "127.0.0.1:0"}, args...), env{ctx: t.Context(), environ: os.Environ(), stdout: io.Discard, stderr: stderr})
		if exitCode(err) != 2 || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q\n%s", err, want, stderr)
		}
	}
}

// mortal is an emulator that ends by itself after a while, with nothing but the standard library.
const mortal = `package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func main() {
	address, creds := os.Args[2], os.Args[4]
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	_ = os.WriteFile(filepath.Join(filepath.Dir(creds), "key"), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	text := "{\"token\": \"emu_TokenTokenTokenTokenTokenToken01\", \"bearer\": \"emu_BearerBearerBearerBearer02\", \"app\": {\"id\": 1, \"installationId\": 2, \"keyFile\": \"key\"}}"
	_ = os.WriteFile(creds+".new", []byte(text), 0o600)
	_ = os.Rename(creds+".new", creds)
	http.HandleFunc("/_emu/info", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{\"contract\": 1}"))
		time.AfterFunc(300*time.Millisecond, func() { os.Exit(9) })
	})
	_ = http.ListenAndServe(address, nil)
}
`

func TestDevWithAnEmulatorThatDies(t *testing.T) {
	dir, out := t.TempDir(), filepath.Join(t.TempDir(), "out")
	if err := os.CopyFS(dir, refemu.Contract); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"main.go": mortal, "go.mod": "module example.com/mortal\n\ngo 1.26\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stderr := new(output)
	err := run([]string{"dev", "--dir", dir, "--out", out, "--emulator", freeAddress(t), "--listen", "127.0.0.1:0", "--forward", "127.0.0.1:0"},
		env{ctx: t.Context(), environ: os.Environ(), stdout: io.Discard, stderr: stderr})
	if exitCode(err) != 3 || !strings.Contains(err.Error(), "the emulator ended by itself") || !strings.Contains(stderr.String(), "ctrl-c ends it") {
		t.Errorf("got %v\n%s", err, stderr)
	}
	if code, _, stderr := harness("report", "gate", "--out", out); code != 3 {
		t.Errorf("the gate after it: %d with %s", code, stderr)
	}
}
