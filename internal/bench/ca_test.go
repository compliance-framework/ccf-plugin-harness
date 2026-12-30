package bench

import (
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
)

// The roots are read once in a process, so each case has one of its own.
func TestTheProcessTrustsItsEmulators(t *testing.T) {
	before := runtime.GOOS == "darwin" && strings.HasPrefix(runtime.Version(), "go1.26")
	for how, want := range map[string][]string{
		"in time":  {"first 200, second 200, not judged: []", "the variables are set"},
		"too late": {"not judged: [connection refused]", "Go reads SSL_CERT_FILE once"},
	} {
		if before { // it never does, and says so
			want = []string{"not judged: [connection refused]", "does not read SSL_CERT_FILE", "Go 1.27 or later, or on Linux, or give the client insecure transport credentials"}
		}
		tmp := t.TempDir()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestTLSInAnotherProcess$", "-test.v")
		cmd.Env = append(os.Environ(), "BENCH_TLS="+how, "TMPDIR="+tmp, "GODEBUG=x509negativeserial=1")
		out, err := cmd.CombinedOutput()
		for _, part := range want {
			if err != nil || !strings.Contains(string(out), part) {
				t.Errorf("%s: %v, want %q in\n%s", how, err, part, out)
			}
		}
	}
}

func TestTLSInAnotherProcess(t *testing.T) {
	how := os.Getenv("BENCH_TLS")
	if how == "" {
		t.Skip("TestTheProcessTrustsItsEmulators starts it")
	}
	if how == "too late" {
		if _, err := (&x509.Certificate{Raw: []byte("x")}).Verify(x509.VerifyOptions{}); err == nil { // whatever comes of it, Go has read the roots
			t.Error("a certificate that is none is a good one")
		}
	}
	if err := SetTrap(); err != nil {
		t.Fatal(err)
	}
	one := theCA.known()
	if err := SetTrap(); err != nil || theCA.known() != one {
		t.Errorf("a second authority, which nobody trusts any more: %v", err)
	}
	var said, wrong []string
	for _, name := range []string{"first", "second"} {
		dir := filepath.Join(t.TempDir(), "out")
		b, err := Start(t.Context(), Options{Contract: refemu.Contract, Register: handlers.Register, Reports: dir})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodGet, "https://"+b.Proxy.Address()+"/orgs/example-org", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+b.Creds.Token)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			said = append(said, fmt.Sprintf("%s %d", name, resp.StatusCode))
		}
		http.DefaultClient.CloseIdleConnections()
		if err := b.Stop(); err != nil {
			t.Fatal(err)
		}
		for _, why := range judge(t, dir).NotJudged {
			if why != "tls-failed, once" {
				t.Errorf("not judged: %s", why)
			}
			wrong = []string{"connection refused"}
		}
	}
	fmt.Printf("%s, not judged: %v\n%s\n", strings.Join(said, ", "), wrong, WhyRefused())
	if data, err := os.ReadFile(os.Getenv("SSL_CERT_FILE")); err == nil && strings.Contains(string(data), "CERTIFICATE") && os.Getenv("GODEBUG") == "x509negativeserial=1,x509sslcertoverrideplatform=1" && os.Getenv("GCE_METADATA_HOST") == strings.TrimPrefix(theTrap.address, "http://") {
		fmt.Println("the variables are set")
	}
}

func TestWhyRefused(t *testing.T) {
	for _, tc := range []struct{ system, version, want string }{
		{"darwin", "go1.26.6", "built with go1.26.6 does not read"}, {"darwin", "go1.27rc1", "reads SSL_CERT_FILE once"},
		{"darwin", "go1.27.5", "reads SSL_CERT_FILE once"}, {"linux", "go1.26.6", "reads SSL_CERT_FILE once"}, {"darwin", "devel +0123", "reads SSL_CERT_FILE once"},
	} {
		if got := whyRefused(tc.system, tc.version); !strings.Contains(got, tc.want) {
			t.Errorf("%s on %s: %s", tc.version, tc.system, got)
		}
	}
}

func TestFilesOfEarlierProcesses(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	for name, age := range map[string]time.Duration{caPrefix + "old.pem": 25 * time.Hour, caPrefix + "new.pem": time.Hour, "other.pem": 1000 * time.Hour} {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, time.Time{}, time.Now().Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	mine, err := caFile()
	if err != nil {
		t.Fatal(err)
	}
	left, err := filepath.Glob(filepath.Join(dir, "*"))
	want := []string{filepath.Join(dir, caPrefix+"new.pem"), filepath.Join(dir, "other.pem"), mine}
	slices.Sort(want)
	if err != nil || !slices.Equal(left, want) {
		t.Errorf("got %q, want %q, %v", left, want, err)
	}
}
