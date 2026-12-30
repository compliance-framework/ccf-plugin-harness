package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
)

func TestMain(m *testing.M) { offline.Main(m) }

// binaries builds the harness and the emulator, as somebody does who tries this by hand.
func binaries(t *testing.T) (harness, refemu string) {
	t.Helper()
	dir := t.TempDir()
	harness, refemu = filepath.Join(dir, "harness"), filepath.Join(dir, "refemu")
	for file, pkg := range map[string]string{harness: "../../../cmd/harness", refemu: "."} {
		if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", file, pkg).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	return harness, refemu
}

// startRefemu starts the emulator on a free port, and waits until it answers.
func startRefemu(t *testing.T, binary, fault, creds string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_ = l.Close()
	cmd := exec.Command(binary, "--listen", address, "--creds-out", creds, "--fault", fault)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		if err := cmd.Wait(); err != nil {
			t.Errorf("the emulator ends with %v", err)
		}
	})
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if resp, err := http.Get("http://" + address + "/_emu/info"); err == nil {
			_ = resp.Body.Close()
			return "http://" + address
		}
		if time.Now().After(deadline) {
			t.Fatal("the emulator does not answer")
		}
	}
}

// The commands of the design's "By hand", with the exit code and the verdict of each.
func TestByHand(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("there is no curl")
	}
	harness, refemu := binaries(t)
	const (
		authorized = `-H "Authorization: Bearer $EMU_TOKEN" `
		exchange   = `-X POST -H "Authorization: Bearer no-jwt" "${EMU_URL%/}/app/installations/1/access_tokens"`
		status     = `{"kind": "status", "op": "orgs/get", "times": 1, "status": 401}`
		queryA     = `{ organization(login: "example-org") { ipAllowListEntries(first: 1) { nodes { id name } } } }`
		queryB     = `{ organization(login: "example-org") { samlIdentityProvider { id } } }`
		down       = `{"kind": "server-error", "op": "orgs/get", "times": 1, "status": 503}`
		cut        = `{"kind": "disconnect", "op": "orgs/get", "times": 1}`
	)
	ours := func(path string) string { return authorized + `"${EMU_URL%/}` + path + `"` }
	graph := func(query string) string {
		data, _ := json.Marshal(map[string]string{"query": query})
		return authorized + `-H "Content-Type: application/json" --data-raw '` + string(data) + `' "${EMU_GRAPHQL_URL}"`
	}
	for _, tc := range []struct {
		name, fault string
		admin       string // a fault that is set over the admin API first
		curl        string // the arguments
		code        int
		says        string // on standard error, or in the answer
	}{
		{"none", "none", "", ours("/orgs/example-org"), 0, `"login":"example-org"`},
		{"field-missing", "field-missing", "", ours("/orgs/example-org"), 1, "response-violation: orgs/get: res.body-invalid"},
		{"wrong-type", "wrong-type", "", ours("/orgs/example-org"), 1, "response-violation: orgs/get: res.body-invalid"},
		{"wrong-enum", "wrong-enum", "", ours("/orgs/example-org/teams"), 1, "response-violation: teams/list: res.body-invalid"},
		{"field-undeclared", "field-undeclared", "", ours("/orgs/example-org"), 1, "response-violation: orgs/get: res.field-undeclared"},
		{"status-undeclared", "status-undeclared", "", ours("/orgs/example-org"), 1, "response-violation: orgs/get: res.status-undeclared"},
		{"fault-header-forged", "fault-header-forged", "", ours("/orgs/example-org"), 1, "response-violation: orgs/get: res.status-undeclared"},
		{"error-envelope", "error-envelope", "", ours("/orgs/no-such-org"), 1, "response-violation: orgs/get: res.error-envelope"},
		{"next-on-last-page", "next-on-last-page", "", ours("/orgs/example-org/teams?per_page=2&page=2"), 1, "response-violation: teams/list: res.pagination"},
		{"next-other-host", "next-other-host", "", ours("/orgs/example-org/teams?per_page=2"), 1, "response-violation: teams/list: res.pagination"},
		{"page-too-long", "page-too-long", "", ours("/orgs/example-org/teams?per_page=2"), 1, "response-violation: teams/list: res.pagination"},
		{"handler-missing", "handler-missing", "", "-i " + ours("/orgs/example-org/members"), 1, "X-Emulator-Gap: not-implemented"},
		{"request-enum", "none", "", ours("/orgs/example-org/members?role=owner"), 1, "request-violation: orgs/list-members: req.param-invalid"},
		{"request-unscoped", "none", "", ours("/orgs/example-org/hooks"), 1, "unscoped-operation: orgs/list-webhooks"},
		{"request-unknown", "none", "", ours("/orgs/example-org/sso"), 1, "unknown-operation: GET api.github.com/orgs/example-org/sso"},
		{"request-unscoped-invalid", "none", "", ours("/orgs/example-org/hooks?per_page=abc"), 1, "unscoped-operation: orgs/list-webhooks"},
		{"base-url-ignored", "none", "", authorized + "https://api.github.com/orgs/example-org", 1, "run.escape: api.github.com:443, once"},

		{"graphql", "none", "", graph(queryA), 0, `"name":"Office 1"`},
		{"graphql-null", "graphql-null", "", graph(queryA), 1, "response-violation: Query.organization: res.body-invalid"},
		{"graphql-extra-key", "graphql-extra-key", "", graph(queryA), 1, "response-violation: Query.organization: res.body-invalid"},
		{"graphql-resolver-missing", "graphql-resolver-missing", "", "-i " + graph(queryA), 1, "X-Emulator-Gap: not-implemented"},
		{"graphql-unscoped-field", "none", "", graph(queryB), 1, "unscoped-operation: Query.organization"},

		{"no credential", "none", "", `"${EMU_URL%/}/orgs/example-org"`, 1, "request-violation: orgs/get: req.auth-shape"},
		{"another scheme", "none", "", `-H "Authorization: Basic $EMU_TOKEN" "${EMU_URL%/}/orgs/example-org"`, 1, "request-violation: orgs/get: req.auth-shape"},
		{"a made-up value", "none", "", `-H "Authorization: Bearer made-up" "${EMU_URL%/}/orgs/example-org"`, 1, "request-violation: orgs/get: req.foreign-credential"},
		{"no JWT on the exchange", "none", "", exchange, 1, "request-violation: apps/create-installation-access-token: req.auth-shape"},
		{"a large page", "none", "", ours("/orgs/example-org/teams?per_page=500"), 0, `"slug":"team-3"`},
		{"a planned 401", "none", status, ours("/orgs/example-org"), 0, `"status":"401"`},
		{"a planned 503", "none", down, ours("/orgs/example-org"), 0, `"status":"503"`},
		{"a planned cut", "none", cut, ours("/orgs/example-org"), 4, "the gate passed, and sh ended with 52"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			creds := filepath.Join(dir, "creds.json")
			address := startRefemu(t, refemu, tc.fault, creds)
			if tc.admin != "" {
				req, err := http.NewRequest(http.MethodPut, address+"/_emu/faults", strings.NewReader(`{"faults": [`+tc.admin+`]}`))
				if err != nil {
					t.Fatal(err)
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil || resp.StatusCode != http.StatusNoContent {
					t.Fatalf("got %+v, %v", resp, err)
				}
				_ = resp.Body.Close()
			}
			cmd := exec.CommandContext(t.Context(), harness, "run", "--contract", "..", "--upstream", address, "--creds", creds, "--out", filepath.Join(dir, "out"), "--", "sh", "-c", "curl -sS "+tc.curl)
			out, _ := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != tc.code || !strings.Contains(string(out), tc.says) {
				t.Errorf("exit code %d with %s\nwant %d with %q", code, out, tc.code, tc.says)
			}
			data, err := os.ReadFile(creds)
			if err != nil {
				t.Fatal(err)
			}
			var made struct{ Token string }
			if err := json.Unmarshal(data, &made); err != nil {
				t.Fatal(err)
			}
			entries, err := os.ReadDir(filepath.Join(dir, "out"))
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if data, err := os.ReadFile(filepath.Join(dir, "out", entry.Name())); err != nil || strings.Contains(string(data), made.Token) {
					t.Errorf("%s holds the token, or cannot be read: %v", entry.Name(), err)
				}
			}
		})
	}
}

// An emulator that dies by itself never passes, whatever a planned cut may do.
func TestAnEmulatorThatDies(t *testing.T) {
	harness, refemu := binaries(t)
	dir := t.TempDir()
	creds := filepath.Join(dir, "creds.json")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_ = l.Close()
	cmd := exec.Command(refemu, "--listen", address, "--creds-out", creds)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop := exec.CommandContext(t.Context(), harness, "run", "--contract", "..", "--upstream", "http://"+address, "--out", filepath.Join(dir, "out"), "--",
		"sh", "-c", `curl -s "${EMU_URL}orgs/example-org"; kill -9 "$REFEMU"; sleep 0.2; curl -s "${EMU_URL}orgs/example-org"; true`)
	stop.Env = append(os.Environ(), "REFEMU="+strconv.Itoa(cmd.Process.Pid))
	out, _ := stop.CombinedOutput()
	_ = cmd.Wait()
	if code := stop.ProcessState.ExitCode(); code != 3 || !strings.Contains(string(out), "not judged: emulator-unreachable, once") {
		t.Errorf("exit code %d with %s", code, out)
	}
}

func TestAnUnknownFault(t *testing.T) {
	_, refemu := binaries(t)
	cmd := exec.CommandContext(t.Context(), refemu, "--fault", "wrong", "--creds-out", filepath.Join(t.TempDir(), "creds.json"))
	pipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(pipe)
	_ = cmd.Wait()
	missing := slices.DeleteFunc(handlers.Faults(), func(name string) bool { return strings.Contains(string(text), name) })
	if code := cmd.ProcessState.ExitCode(); code != 2 || len(missing) != 0 {
		t.Errorf("exit code %d with %s", code, text)
	}
}
