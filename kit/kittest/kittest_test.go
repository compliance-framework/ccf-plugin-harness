package kittest

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

func get(t *testing.T, e *Env, address string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+e.Creds.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestEnv(t *testing.T) {
	t.Parallel()
	e := Start(t, refemu.Contract, handlers.Register, Scenario("baseline"))
	if got := get(t, e, e.URL+"orgs/example-org"); got != 200 {
		t.Errorf("got %d", got)
	}
	e.Faults(contract.Fault{Kind: "status", Op: "orgs/get", Times: 1, Status: 401})
	if first, second := get(t, e, e.URL+"orgs/example-org"), get(t, e, e.URL+"orgs/example-org"); first != 401 || second != 200 {
		t.Errorf("a fault: %d and %d", first, second)
	}
	e.Seed("apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: x, description: x }\nextends: baseline\nstate: { team: [{ key: example-org/team-1, remove: true }] }\n")
	if got := len(e.State()["team"]); got != 2 {
		t.Errorf("%d teams after a seed", got)
	}
	e.Faults(contract.Fault{Kind: "status", Op: "orgs/get", Status: 401})
	e.Reset("baseline")
	if got := get(t, e, e.URL+"orgs/example-org"); got != 200 || len(e.State()["team"]) != 3 {
		t.Errorf("after a reset: %d with %d teams", got, len(e.State()["team"]))
	}
	if all := e.Transcript(); len(all) != 4 || all[1].Response.Status != 401 {
		t.Errorf("got %d records", len(all))
	}
	if !strings.HasSuffix(e.GraphQLURL, "/graphql") {
		t.Errorf("GraphQL is at %s", e.GraphQLURL)
	}
}

// recorder is a test that fails without failing this one.
type recorder struct {
	testing.TB
	cleanups []func()
	errors   []string
	logs     []string
}

func (r *recorder) Cleanup(f func()) { r.cleanups = append(r.cleanups, f) }
func (r *recorder) Errorf(format string, args ...any) {
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

func (r *recorder) Log(args ...any) { r.logs = append(r.logs, fmt.Sprintln(args...)) }

func (r *recorder) end() {
	for _, f := range slices.Backward(r.cleanups) {
		f()
	}
}

func TestWhatFailsATest(t *testing.T) {
	missing, err := handlers.With("handler-missing")
	if err != nil {
		t.Fatal(err)
	}
	broken := func(s *kit.Server) {
		s.Handle("orgs/get", func(*kit.Request) (*kit.Response, error) { panic("hahaha") })
	}
	for _, tc := range []struct {
		name, path string
		want       string // empty: the test passes
	}{
		{"clean", "orgs/example-org", ""},
		{"a wrong request", "orgs/example-org/members?role=owner", "not-implemented: orgs/list-members"},
		{"a run that cannot be judged", "orgs/example-org", "emulator-failed: orgs/get: panic at kittest/kittest_test.go:"},
		{"an operation that is not in the scope", "orgs/example-org/hooks", "unscoped-operation: orgs/list-webhooks"},
	} {
		r := &recorder{TB: t}
		register := missing
		if tc.name == "a run that cannot be judged" {
			register = broken
		}
		e := Start(r, refemu.Contract, register)
		get(t, e, e.URL+tc.path)
		r.end()
		if logs := strings.Join(r.logs, "\n"); strings.Contains(logs, "the emulator says: the handler of orgs/get panics") != (tc.name == "a run that cannot be judged") || strings.Contains(logs, "hahaha") {
			t.Errorf("%s: the test says %s", tc.name, logs)
		}
		if (len(r.errors) > 0) != (tc.want != "") || tc.want != "" && !strings.Contains(r.errors[0], tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, r.errors, tc.want)
		}
	}
}

// A client that ignores the address reaches nobody, whichever client of the process it is.
func TestTheTrap(t *testing.T) {
	r := &recorder{TB: t}
	e := Start(r, refemu.Contract, handlers.Register)
	if got := get(t, e, "https://vendor.invalid/orgs/example-org"); got != 0 {
		t.Errorf("the vendor answers %d", got)
	}
	r.end()
	if len(r.errors) != 1 || !strings.Contains(r.errors[0], "run.escape: vendor.invalid:443, once") {
		t.Errorf("got %q", r.errors)
	}
	if got := get(t, e, "https://vendor.invalid/orgs/example-org"); got != 0 { // after the end too
		t.Errorf("the vendor answers %d", got)
	}
	if os.Getenv("NO_PROXY") != "localhost,127.0.0.1,::1" {
		t.Error("the environment can lead past the trap")
	}
}

func TestReportsThatAreKept(t *testing.T) {
	kept := t.TempDir()
	t.Setenv(reportDirVar, kept)
	for _, want := range []string{"TestReportsThatAreKept", "TestReportsThatAreKept-2"} {
		r := &recorder{TB: t}
		Start(r, refemu.Contract, handlers.Register)
		r.end()
		if _, err := os.Stat(filepath.Join(kept, want, contract.TranscriptFile)); err != nil || len(r.errors) != 0 {
			t.Errorf("%v, %q", err, r.errors)
		}
	}
}

// go test shows what a test says only when it fails, so the warning stands beside the reports too.
func TestAtDebug(t *testing.T) {
	for level, want := range map[string]bool{"info": false, "debug": true} {
		kept := t.TempDir()
		t.Setenv(reportDirVar, kept)
		t.Setenv(report.LevelVar, level)
		r := &recorder{TB: t}
		Start(r, refemu.Contract, handlers.Register)
		r.end()
		text, _ := os.ReadFile(filepath.Join(kept, "TestAtDebug", "NOT-FOR-SHARING.txt"))
		if strings.Contains(string(text), "bodies") != want || strings.Contains(strings.Join(r.logs, "\n"), "not for sharing") != want {
			t.Errorf("%s: beside the reports stands %q, and the test says %q", level, text, r.logs)
		}
	}
}

// Go reads the proxy variables once in a process. When Start comes after that, a test fails, in a process of
// its own here.
func TestStartThatIsTooLate(t *testing.T) {
	if os.Getenv("KITTEST_CHILD") != "" {
		if resp, err := http.Get("http://vendor.invalid/"); err == nil {
			_ = resp.Body.Close()
		}
		Start(t, refemu.Contract, handlers.Register)
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestStartThatIsTooLate$", "-test.v")
	cmd.Env = append(os.Environ(), "KITTEST_CHILD=yes", "HTTP_PROXY=http://127.0.0.1:1", "HTTPS_PROXY=http://127.0.0.1:1")
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "kittest: this process made a request before the emulator started") || !strings.Contains(string(out), "or call kittest.Trap in TestMain") {
		t.Errorf("%v\n%s", err, out)
	}
	cmd = exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestStartThatIsTooLate$", "-test.v")
	cmd.Env = append(os.Environ(), "KITTEST_CHILD=yes", "KITTEST_TRAP=yes", "HTTP_PROXY=http://127.0.0.1:1", "HTTPS_PROXY=http://127.0.0.1:1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("with the trap in TestMain: %v\n%s", err, out)
	}
}

func TestMain(m *testing.M) {
	if err := offline.Set(); err != nil {
		panic(err)
	}
	if os.Getenv("KITTEST_TRAP") != "" {
		Trap()
	}
	os.Exit(m.Run())
}

// A client that refuses the certificate of the address never gets to its request. The test fails, also when the client gets
// over it, and says what helps.
func TestAClientThatRefusesTheCertificate(t *testing.T) {
	r := &recorder{TB: t}
	e := Start(r, refemu.Contract, handlers.Register)
	if e.GRPC != "" {
		t.Errorf("there is an address for gRPC, %s, and no specification of it", e.GRPC)
	}
	address := strings.TrimSuffix(strings.TrimPrefix(e.URL, "http://"), "/")
	if _, err := tls.Dial("tcp", address, &tls.Config{RootCAs: x509.NewCertPool()}); err == nil {
		t.Error("the client trusts nobody, and takes the certificate")
	}
	r.end()
	if len(r.errors) != 1 || !strings.HasPrefix(r.errors[0], "kittest: tls-failed, once: ") || !strings.Contains(r.errors[0], "SSL_CERT_FILE") {
		t.Errorf("got %q", r.errors)
	}
}
