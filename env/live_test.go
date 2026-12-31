package env

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/e2e/stack"
	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

func TestMain(m *testing.M) {
	if err := offline.Set(); err != nil {
		fmt.Fprintln(os.Stderr, "offline:", err)
		os.Exit(1)
	}
	code := m.Run()
	if built.harness != "" {
		_ = os.RemoveAll(filepath.Dir(built.harness))
	}
	os.Exit(code)
}

// The tests in this file start the Environments as a user does. They take the fixed ports and need docker or container, and
// those with the whole stack pull its images. So they run only when HARNESS_TEST_STACK is set, one at a time. HARNESS_ENGINE
// chooses as it does for the command:
//
//	HARNESS_TEST_STACK=1 HARNESS_ENGINE=container go test -v ./env
func live(t *testing.T) (System, Options, *output) {
	t.Helper()
	if os.Getenv("HARNESS_TEST_STACK") == "" {
		t.Skip("HARNESS_TEST_STACK is not set")
	}
	programs(t)
	said := &output{}
	sys := System{Environ: append(os.Environ(), "PATH="+fakeTools(t)+":"+os.Getenv("PATH")), Stderr: io.MultiWriter(said, t.Output()), Self: built.harness,
		Fetch: func(context.Context, string) error { return nil }}
	t.Setenv("PATH", fakeTools(t)+":"+os.Getenv("PATH"))
	d := engineOf(t, sys)
	o := Options{Mode: Emulated, Engine: d.Name(), Root: t.TempDir(), Plugin: "plugin-reference", API: "0.23.0", Agent: "0.10.0"}
	t.Cleanup(func() {
		if err := Down(context.Background(), sys, o.Root); err != nil {
			t.Error(err)
		}
		if left := d.containers(t, "ccf-harness-emulator", stack.Project, "ccf-harness-agent-"); len(left) > 0 {
			t.Errorf("containers are left: %v", left)
		}
		if err := freePorts(context.Background(), d, []int{18080, 18081, 18090, 18000, 18050}); err != nil {
			t.Error(err)
		}
	})
	return sys, o, said
}

// engine is the one of these tests, which look at it with commands of their own.
type engine struct {
	stack.Engine
	run func(ctx context.Context, args ...string) (string, error)
}

func engineOf(t *testing.T, sys System) engine {
	t.Helper()
	e, _, _, err := stack.Choose(t.Context(), os.Getenv("HARNESS_ENGINE"), sys.Environ)
	if err != nil {
		t.Fatal(err)
	}
	return engine{e, e.(interface {
		Run(ctx context.Context, args ...string) (string, error)
	}).Run}
}

func (e engine) isDocker() bool { return e.Name() == stack.DockerEngine }

// containers names those that are there, also the ones that have ended, whose names begin with one of these.
func (e engine) containers(t *testing.T, prefixes ...string) []string {
	t.Helper()
	args := []string{"list", "--all", "--quiet"}
	if e.isDocker() {
		args = []string{"ps", "--all", "--format", "{{.Names}}"}
	}
	out, err := e.run(context.Background(), args...)
	if err != nil {
		t.Errorf("which containers there are: %v", err)
	}
	return slices.DeleteFunc(strings.Fields(out), func(name string) bool {
		return !slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(name, prefix) })
	})
}

// networks names those whose names begin so.
func (e engine) networks(t *testing.T, prefix string) []string {
	t.Helper()
	args := []string{"network", "list", "--quiet"}
	if e.isDocker() {
		args = []string{"network", "ls", "--format", "{{.Name}}"}
	}
	out, err := e.run(context.Background(), args...)
	if err != nil {
		t.Errorf("which networks there are: %v", err)
	}
	return slices.DeleteFunc(strings.Fields(out), func(name string) bool { return !strings.HasPrefix(name, prefix) })
}

type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(b []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(b)
}

func (o *output) reset() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.b.Reset()
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

var built struct {
	sync.Once
	harness, linux, emulator string
	err                      error
}

const refemu = "../internal/refemu"

// programs builds the harness, for this machine and for the containers.
func programs(t *testing.T) {
	t.Helper()
	built.Do(func() {
		dir, err := os.MkdirTemp("", "harness-env-test-")
		if err != nil {
			built.err = err
			return
		}
		built.harness, built.linux = filepath.Join(dir, "harness"), filepath.Join(dir, "harness-linux")
		for program, goos := range map[string]string{built.harness: runtime.GOOS, built.linux: "linux"} {
			cmd := exec.Command("go", "build", "-o", program, "../cmd/harness")
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos)
			if out, err := cmd.CombinedOutput(); err != nil {
				built.err = errors.Join(built.err, fmt.Errorf("%w: %s", err, out))
			}
		}
	})
	if built.err != nil {
		t.Fatal(built.err)
	}
}

// fakeTools are programs with the right versions, so that no test builds the real ones.
func fakeTools(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, version := range map[string]string{"opa": "1.21.3", "goreleaser": "2.20.6", "gooci": "0.0.12"} {
		script(t, filepath.Join(dir, name), "echo Version: "+version)
	}
	return dir
}

func script(t *testing.T, name, text string) {
	t.Helper()
	if err := os.WriteFile(name, []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func body(t *testing.T, method, url, token string, in any) (int, string) {
	t.Helper()
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(out)
}

func TestLiveStack(t *testing.T) {
	sys, o, said := live(t)
	o.Mode, o.EmulatorDir, o.HarnessBinary = CCFE2E, refemu, built.linux
	ctx := t.Context()
	if _, err := stack.Open(ctx, o.Root); err == nil {
		t.Fatal("there is a stack before it was started")
	}
	other := "ccf-harness-other-" + newID()
	d, remove := engineOf(t, sys), "delete"
	if d.isDocker() {
		remove = "rm"
	}
	if _, err := d.run(ctx, "network", "create", "--label", "com.docker.compose.project="+other, other); err != nil {
		t.Fatal(err)
	}
	defer func() { // `down` below leaves it alone
		if _, err := d.run(context.Background(), "network", remove, other); err != nil {
			t.Error(err)
		}
	}()
	if err := Up(ctx, sys, o); err != nil {
		t.Fatal(err)
	}
	s, err := stack.Open(ctx, o.Root)
	if err != nil {
		t.Fatal(err)
	}
	second := o
	second.Root = t.TempDir()
	if err := Up(ctx, sys, second); err == nil || !strings.Contains(err.Error(), "is there already, from "+s.Dir()) {
		t.Errorf("a second stack: %v", err)
	}
	if d.isDocker() { // what container says of a network is not looked at: a test of the stack has the flag that makes it
		if closed, err := d.run(ctx, "network", "inspect", "--format", "{{.Internal}}", stack.Project+"_closed"); err != nil || closed != "true" {
			t.Errorf("the network of the agent has a way out: %s, %v", closed, err)
		}
	}
	t.Run("the admin", func(t *testing.T) {
		if status, answer := body(t, http.MethodGet, stack.API+"/api/admin/risk-templates", token(t, s), nil); status != http.StatusOK {
			t.Errorf("%d %s", status, answer)
		}
	})
	t.Run("a risk", func(t *testing.T) { aRisk(t, s) })
	t.Run("rounds", func(t *testing.T) { rounds(t, s, d) })
	t.Run("the agent", func(t *testing.T) { theAgent(t, s, d) })
	t.Run("a fresh database", func(t *testing.T) {
		before := *s
		if err := s.Fresh(ctx); err != nil {
			t.Fatal(err)
		}
		if s.Admin.Password == before.Admin.Password || s.Agent.ClientSecret == before.Agent.ClientSecret {
			t.Error("the credentials are the old ones")
		}
		status, answer := body(t, http.MethodGet, stack.API+"/api/admin/risk-templates", token(t, s), nil)
		if status != http.StatusOK || strings.Contains(answer, "harness-test") {
			t.Errorf("%d %s", status, answer)
		}
		after := *s
		if err := s.Fresh(ctx); err != nil || s.Admin != after.Admin {
			t.Errorf("one that nobody used was made again: %v", err)
		}
		aRisk(t, s)
	})
	t.Run("the secrets", func(t *testing.T) {
		for _, secret := range []string{s.Admin.Password, s.Agent.ClientSecret, s.Settings.JWTSecret, s.Settings.DatabasePassword} {
			if strings.Contains(said.String(), secret) {
				t.Error("one was said")
			}
			err := filepath.WalkDir(s.Dir(), func(name string, entry os.DirEntry, err error) error {
				if err != nil || entry.IsDir() {
					return err
				}
				data, err := os.ReadFile(name)
				if info, _ := entry.Info(); bytes.Contains(data, []byte(secret)) && info.Mode().Perm() != 0o600 {
					t.Errorf("%s has one, with the mode %v", name, info.Mode())
				}
				return err
			})
			if err != nil {
				t.Error(err)
			}
		}
	})
	if err := Down(ctx, sys, o.Root); err != nil {
		t.Fatal(err)
	}
	if _, err := stack.Open(ctx, o.Root); err == nil {
		t.Error("the stack is still there")
	} else if _, ok := errors.AsType[*stack.NotUpError](err); !ok {
		t.Error(err)
	}
}

func token(t *testing.T, s *stack.Stack) string {
	t.Helper()
	token, err := s.Token(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// aRisk sends what the agent sends for a check that failed. The fixture ties it to a plan, so the API makes a risk.
func aRisk(t *testing.T, s *stack.Stack) {
	token := token(t, s)
	const policy = "compliance_framework.harness_test"
	if status, answer := body(t, http.MethodPost, stack.API+"/api/admin/risk-templates", token, map[string]any{"plugin-id": s.Plugin, "policy-package": policy, "name": "harness-test", "title": "t", "statement": "s",
		"likelihood-hint": "low", "impact-hint": "low", "violation-ids": []string{"v"}, "is-active": true}); status != http.StatusCreated {
		t.Fatalf("the template: %d %s", status, answer)
	}
	when := time.Now().Add(-time.Minute) // the clock of docker's machine can be behind, and the API wants no time to come
	stream := "9f3f1f0e-5b52-4a6f-8a77-3f0c6c0f7a01"
	status, answer := body(t, http.MethodPost, stack.API+"/api/evidence", token, map[string]any{"UUID": stream, "Title": "t", "Description": "d", "Start": when, "End": when,
		"Labels": map[string]string{"_plugin": s.Plugin, "_policy": policy}, "Props": []any{map[string]string{"name": "_violation_id", "value": "v"}}, "Status": map[string]string{"state": "not-satisfied", "reason": "fail"}})
	if status != http.StatusCreated {
		t.Fatalf("the evidence: %d %s", status, answer)
	}
	var made struct{ Data struct{ ID string } }
	_ = json.Unmarshal([]byte(answer), &made)
	id := made.Data.ID
	if id == "" {
		_, answer = body(t, http.MethodGet, stack.API+"/api/evidence/latest/"+stream, token, nil)
		_ = json.Unmarshal([]byte(answer), &made)
		id = made.Data.ID
	}
	var risks struct{ Data []any }
	for end := time.Now().Add(time.Minute); time.Now().Before(end) && len(risks.Data) == 0; time.Sleep(500 * time.Millisecond) {
		status, answer = body(t, http.MethodGet, stack.API+"/api/evidence/"+id+"/risks", token, nil)
		_ = json.Unmarshal([]byte(answer), &risks)
	}
	if len(risks.Data) != 1 {
		t.Errorf("the evidence %s has no risk: %d %s", id, status, answer)
	}
}

func rounds(t *testing.T, s *stack.Stack, d engine) {
	ctx := t.Context()
	creds, err := s.AgentVariables(proxy.ModeEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	want := `^http://proxy:18080/$`
	if !d.isDocker() { // it has no names
		want = `^http://192\.168\.\d+\.\d+:18080/$`
	}
	if !regexp.MustCompile(want).MatchString(creds["EMU_URL"]) || creds["EMU_APP_KEY_FILE"] != "/work/emu/creds/app-key.pem" {
		t.Errorf("the variables of the agent: %v", creds["EMU_URL"])
	}
	ca, err := os.ReadFile(filepath.Join(s.Dir(), "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.StartProxy(ctx, "r1-token", proxy.ModeEndpoint); err != nil {
		t.Fatal(err)
	}
	if again, err := os.ReadFile(filepath.Join(s.Dir(), "ca.pem")); err != nil || bytes.Equal(ca, again) {
		t.Errorf("the new proxy has the old authority, %v", err)
	}
	if status, answer := body(t, http.MethodGet, stack.Endpoint+"/orgs/example-org", creds["EMU_TOKEN"], nil); status != http.StatusOK {
		t.Errorf("a call: %d %s", status, answer)
	}
	reports, err := s.StopProxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(reports, contract.StateFile))
	if err != nil {
		t.Fatal(err)
	}
	if state, err := contract.ParseRunState("state.json", data); err != nil || !state.Complete || state.Exchanges != 1 || state.Escapes != 0 {
		t.Errorf("the reports: %s, %v", data, err)
	}
	if err := s.StartProxy(ctx, "r1-token", proxy.ModeEndpoint); err == nil || !strings.Contains(err.Error(), "has the reports of another run already") {
		t.Errorf("a name that was used: %v", err)
	}
	if err := s.StartProxy(ctx, "../r", proxy.ModeEndpoint); err == nil {
		t.Error("a name that leaves the folder is taken")
	}
	if err := s.StartProxy(ctx, "r1-idle", proxy.ModeEndpoint); err != nil {
		t.Fatal(err)
	}
}

func theAgent(t *testing.T, s *stack.Stack, d engine) {
	api, err := s.AgentAPI(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	registry, err := s.AgentRegistry(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(t.TempDir(), "config.yml")
	write := func(plugins string) {
		if err := os.WriteFile(config, []byte("daemon: false\nverbosity: 1\napi:\n  url: "+api+"\n"+plugins), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	none := func() {
		if left := d.containers(t, "ccf-harness-agent-"); len(left) > 0 {
			t.Errorf("the container is still there: %v", left)
		}
	}
	write("plugins:\n  " + s.Plugin + ":\n    source: " + registry + "/none:v1\n    policies: []\n")
	var log bytes.Buffer
	code, err := s.RunAgent(t.Context(), config, &log)
	if err != nil {
		t.Fatal(err)
	}
	if code == 0 || !strings.Contains(log.String(), "none:v1") {
		t.Errorf("an agent whose plugin is not there ends with %d: %s", code, log.String())
	}
	if strings.Contains(log.String(), s.Agent.ClientSecret) {
		t.Error("the log has the key")
	}
	none()
	if _, err := s.RunAgent(t.Context(), filepath.Join(t.TempDir(), "none"), io.Discard); err == nil {
		t.Error("a configuration that is not there is no error")
	}
	write("plugins: {}\n")
	cut, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.RunAgent(cut, config, io.Discard); !errors.Is(err, context.Canceled) {
		t.Errorf("one that is stopped: %v", err)
	}
	none()
}

func state200(t *testing.T) string {
	t.Helper()
	status, answer := body(t, http.MethodGet, stack.Endpoint+contract.ReadyPath, "", nil)
	if status != http.StatusOK {
		t.Errorf("the ready address: %d %s", status, answer)
	}
	return strings.TrimSpace(answer)
}

func TestLiveNone(t *testing.T) {
	sys, o, _ := live(t)
	o.Emulator, o.Plugin = None, "plugin-that-nobody-made"
	sys.Environ = append(sys.Environ, "DOCKER_HOST=unix:///nowhere") // it needs none
	if err := Up(t.Context(), sys, o); err != nil {
		t.Fatal(err)
	}
	if got := state200(t); got != `{"state":"no-emulator"}` {
		t.Error(got)
	}
	if text, err := os.ReadFile(filepath.Join(o.Root, "emu", envFile)); err != nil || strings.Contains(string(text), "EMU_") {
		t.Errorf("env.sh: %s, %v", text, err)
	}
}

func copied(t *testing.T, to string) {
	t.Helper()
	// It is a package of the harness, so its copy has to be in the module for go to build it.
	if err := copyTree(refemu, to); err != nil {
		t.Fatal(err)
	}
}

// The folder of the emulator is not there at first, then there, then broken, then read-only.
func TestLiveSource(t *testing.T) {
	sys, o, said := live(t)
	repo, err := os.MkdirTemp(".", "testdata-live-") // in the module, whose packages it imports
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(repo, "emulator"), 0o755)
		_ = os.RemoveAll(repo)
	})
	source := filepath.Join(repo, "emulator")
	o.Emulator, o.EmulatorDir = FromSource, source
	ctx := t.Context()
	if err := Up(ctx, sys, o); err != nil {
		t.Fatal(err)
	}
	if got := state200(t); got != `{"state":"no-emulator"}` {
		t.Error(got)
	}
	if err := Reload(ctx, sys, o.Root); err == nil || !strings.Contains(err.Error(), "no emulator at") {
		t.Errorf("a folder that is not there: %v", err)
	}
	copied(t, source)
	if err := Reload(ctx, sys, o.Root); err != nil {
		t.Fatal(err)
	}
	if got := state200(t); got != `{"state":"ready"}` {
		t.Error(got)
	}
	before, err := readState(filepath.Join(mustRoot(t, o.Root), "emu"))
	if err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(source, "cmd", "broken.go")
	if err := os.WriteFile(broken, []byte("package main\nvar x int = \"text\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Reload(ctx, sys, o.Root); err == nil || !strings.Contains(said.String(), "broken.go:2") {
		t.Errorf("one that does not build: %v", err)
	}
	after, err := readState(before.dir)
	if err != nil || len(after.Processes) != 2 || after.Processes[0] != before.Processes[0] || !after.runs(after.Processes[1]) {
		t.Errorf("the ones that ran were touched: %+v, %v", after, err)
	}
	state200(t)
	if err := os.Remove(broken); err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(source, func(name string, entry os.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			defer t.Cleanup(func() { _ = os.Chmod(name, 0o755) })
			return os.Chmod(name, 0o555)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := Reload(ctx, sys, o.Root); err != nil {
		t.Fatalf("a read-only folder: %v", err)
	}
	if got := state200(t); got != `{"state":"ready"}` {
		t.Error(got)
	}
	// `harness run` beside it, with the same emulator.
	run := exec.CommandContext(ctx, built.harness, "run", "--contract", source, "--upstream", "http://127.0.0.1:18090", "--creds", filepath.Join(o.Root, "emu", "creds", "creds.json"),
		"--out", filepath.Join(t.TempDir(), "out"), "--", "sh", "-c", `curl -fsS -H "Authorization: Bearer $EMU_TOKEN" "${EMU_URL}orgs/example-org"; echo " $EMU_URL"`)
	if out, err := run.CombinedOutput(); err != nil || !strings.Contains(string(out), "example-org") || strings.Contains(string(out), " http://127.0.0.1:18080/\n") {
		t.Errorf("harness run beside it: %v, %s", err, out)
	}
}

func mustRoot(t *testing.T, root string) string {
	t.Helper()
	dir, err := folderOf(root)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Dir(dir)
}

// The published image is found by the tree of a commit, a branch or HEAD, and can come late.
func TestLiveImage(t *testing.T) {
	sys, o, said := live(t)
	if e := engineOf(t, sys); !e.isDocker() {
		t.Skip("this one needs docker: it pushes an image to a registry on the network of docker's own machine, and " + e.Name() + " has none")
	}
	d := sys.docker()
	ctx := t.Context()
	// On the network of docker's own machine: its daemon does the pull, and that of Docker Desktop does not reach what is
	// published on this one.
	registry, address := "ccf-harness-registry-"+newID(), "127.0.0.1:18095"
	if _, err := d.Run(ctx, "run", "--detach", "--name", registry, "--network", "host", "--env", "REGISTRY_HTTP_ADDR="+address, "registry:2"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.RemoveContainer(context.Background(), registry) }()
	sys.registry = address + "/ccf-harness-test"
	const tree = "0123456789abcdef0123456789abcdef01234567"
	bin := t.TempDir()
	script(t, filepath.Join(bin, "gh"), `case "$2" in
*/git/trees/HEAD | */git/trees/feat/one | */git/trees/89abcdef0123456789abcdef0123456789abcdef) echo '{"tree":[{"path":"emulator","type":"tree","sha":"`+tree+`"}]}' ;;
*/git/trees/bare) echo '{"tree":[{"path":"emulator","type":"blob","sha":"`+tree+`"}]}' ;;
*) echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;;
esac`)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	sys.pullPatience, sys.pullInterval = 30*time.Second, 200*time.Millisecond

	o.Commit = "main"
	if err := Up(ctx, sys, o); err == nil || !strings.Contains(err.Error(), "no commit or branch main") {
		t.Errorf("an unknown branch: %v", err)
	}
	o.Commit = "bare"
	if err := Up(ctx, sys, o); err == nil || !strings.Contains(err.Error(), "has no emulator at bare") {
		t.Errorf("a commit without one: %v", err)
	}
	if _, err := os.Stat(filepath.Join(o.Root, "emu")); err == nil {
		t.Error("something was written before the commit was known")
	}

	// It is pushed when the first pull has failed.
	arch, err := d.Answers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	maker := &up{System: sys, Options: Options{EmulatorDir: refemu}, state: &state{ID: newID(), dir: t.TempDir()}, d: d, arch: arch}
	image, err := maker.buildImage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	name := sys.registry + "/plugin-reference-emulator:tree-" + tree[:12]
	defer func() {
		_ = d.RemoveImage(context.Background(), image)
		_ = d.RemoveImage(context.Background(), name)
	}()
	pushed := make(chan error, 1)
	go func() {
		for !strings.Contains(said.String(), "cannot be pulled yet") && ctx.Err() == nil {
			time.Sleep(20 * time.Millisecond)
		}
		_, err := d.Run(ctx, "tag", image, name)
		if err == nil {
			_, err = d.Run(ctx, "push", "--quiet", name)
		}
		pushed <- errors.Join(err, d.RemoveImage(ctx, name))
	}()
	for _, commit := range []string{"HEAD", "feat/one", "89abcdef0123456789abcdef0123456789abcdef"} {
		o.Commit = commit
		if err := Up(ctx, sys, o); err != nil {
			t.Fatalf("%s: %v", commit, err)
		}
		if commit == "HEAD" {
			if err := <-pushed; err != nil {
				t.Log(err) // the image can be in use by then
			}
		}
		if got := state200(t); got != `{"state":"ready"}` {
			t.Error(got)
		}
		creds := filepath.Join(o.Root, "emu", "creds")
		for _, file := range []string{"creds.json", "app-key.pem"} {
			info, err := os.Stat(filepath.Join(creds, file))
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("%s: %v, %v", file, info, err)
			}
			if _, err := os.ReadFile(filepath.Join(creds, file)); err != nil {
				t.Error(err)
			}
		}
		if err := Down(ctx, sys, o.Root); err != nil {
			t.Fatal(err)
		}
	}
	sys.pullPatience = time.Second
	o.Plugin = "plugin-late"
	err = Up(ctx, sys, o)
	if _, ok := errors.AsType[*stack.InfraError](err); !ok || !strings.Contains(err.Error(), "plugin-late-emulator:tree-0123456789ab is not there after 1s") {
		t.Errorf("one that never comes: %v", err)
	}
}

// An `up` that fails half-way leaves what it started, and `down` takes it away.
func TestLiveHalfway(t *testing.T) {
	sys, o, _ := live(t)
	d := engineOf(t, sys)
	ctx := t.Context()
	for _, mode := range []string{Emulated, CCFE2E} {
		one := sys
		o.Mode, o.EmulatorDir = mode, refemu
		if mode == Emulated {
			one.Self = "/bin/echo" // a proxy that ends at once
		} else {
			o.HarnessBinary, o.API = built.linux, "0.0.0-none"
		}
		err := Up(ctx, one, o)
		if _, ok := errors.AsType[*stack.InfraError](err); !ok || !strings.Contains(err.Error(), "harness env down --root") {
			t.Fatalf("%s: %v", mode, err)
		}
		t.Log(err)
		if d.Publisher(ctx, 18090) == "" {
			t.Errorf("%s: nothing was started, so this shows nothing", mode)
		}
		if err := Up(ctx, one, o); err == nil || !strings.Contains(err.Error(), "is there already") {
			t.Errorf("%s: up again: %v", mode, err)
		}
		if err := Down(ctx, sys, o.Root); err != nil {
			t.Fatal(err)
		}
		if err := Down(ctx, sys, o.Root); err != nil {
			t.Errorf("down twice: %v", err)
		}
	}
	// One who holds a port is named and stays.
	o.Mode = Emulated
	holder := "ccf-harness-holder-" + newID()
	if _, err := d.run(ctx, "run", "--detach", "--name", holder, "--publish", "127.0.0.1:18081:5000", "registry:2"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.RemoveContainer(context.Background(), holder) }()
	if err := Up(ctx, sys, o); err == nil || !strings.Contains(err.Error(), "18081 by the container "+holder) {
		t.Errorf("a port in use: %v", err)
	}
	if d.Publisher(ctx, 18081) != holder {
		t.Error("the holder of the port is gone")
	}
	if err := d.RemoveContainer(ctx, holder); err != nil {
		t.Error(err)
	}
}

// A gRPC client in the agent's network reaches the proxy at the address for the agent, with TLS and the token of the emulator. It
// gets there in an image, since not every engine mounts a file.
func TestLiveGRPC(t *testing.T) {
	sys, o, _ := live(t)
	o.Mode, o.EmulatorDir, o.HarnessBinary = CCFE2E, "../internal/refgrpc", built.linux
	ctx := t.Context()
	d, folder := engineOf(t, sys), t.TempDir()
	client := filepath.Join(folder, "files", "client", "run") // the tests of cmd/harness have one
	if err := os.MkdirAll(filepath.Dir(client), 0o755); err != nil {
		t.Fatal(err)
	}
	build := exec.CommandContext(ctx, "go", "test", "-c", "-o", client, "../cmd/harness")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if err := Up(ctx, sys, o); err != nil {
		t.Fatal(err)
	}
	s, err := stack.Open(ctx, o.Root)
	if err != nil {
		t.Fatal(err)
	}
	set, err := s.AgentVariables(proxy.ModeEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	proxy, _, err := net.SplitHostPort(set["EMU_GRPC_ENDPOINT"])
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(filepath.Join(s.Dir(), "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	variables := filepath.Join(folder, "variables")
	if err := errors.Join(os.WriteFile(filepath.Join(folder, "files", "client", "ca.pem"), ca, 0o644),
		os.WriteFile(filepath.Join(folder, "Dockerfile"), []byte("FROM scratch\nCOPY files/ /\nENTRYPOINT [\"/client/run\"]\n"), 0o644),
		os.WriteFile(variables, []byte("SSL_CERT_FILE=/client/ca.pem\nNO_PROXY="+proxy+"\nHTTPS_PROXY=http://"+proxy+":18081\nEMU_TOKEN="+set["EMU_TOKEN"]+"\n"), 0o600)); err != nil {
		t.Fatal(err)
	}
	arch, err := d.Answers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	image, network := "ccf-harness-client-"+newID(), stack.Project
	if d.isDocker() {
		network += "_closed"
	}
	if err := d.Build(ctx, image, arch, folder); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.RemoveImage(context.Background(), image) }()
	if out, err := d.run(ctx, "run", "--rm", "--name", image, "--network", network, "--env-file", variables, image, "client", "crates", set["EMU_GRPC_ENDPOINT"], ""); err != nil {
		t.Errorf("%v: %s", err, out)
	}
	reports, err := s.StopProxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(reports, contract.StateFile))
	if state, parseErr := contract.ParseRunState("state.json", data); err != nil || parseErr != nil || state.Exchanges == 0 || state.Escapes != 0 {
		t.Errorf("the reports: %s, %v", data, err)
	}
}

// A branch whose emulator does not compile, or ends at once, can still be worked on: `up` comes up and says so, and nothing
// takes what answers for an emulator.
func TestLiveSourceThatIsBroken(t *testing.T) {
	sys, o, said := live(t)
	repo, err := os.MkdirTemp(".", "testdata-live-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(repo) })
	sys.Fetch = func(ctx context.Context, dir string) error {
		return (&specs.Tool{Dir: dir, Download: &specs.Downloader{}, Note: func(string) {}}).Fetch(ctx)
	}
	source := filepath.Join(repo, "emulator")
	copied(t, source)
	o.Emulator, o.EmulatorDir = FromSource, source
	ctx := t.Context()
	const doesNotBuild = `{"state":"emulator-does-not-build"}`
	main, scope := filepath.Join(source, "cmd", "main.go"), filepath.Join(source, "scope.json")
	put := func(name, text string) (old string) {
		t.Helper()
		data, err := os.ReadFile(name)
		if err == nil {
			err = os.WriteFile(name, []byte(text), 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	const endsAtOnce = "package main\n\nimport \"os\"\n\nfunc main() { _, _ = os.Stderr.WriteString(\"why it ended\"); os.Exit(2) }\n"
	isBroken := func(what string) {
		t.Helper()
		if got := state200(t); got != doesNotBuild {
			t.Errorf("%s: %s", what, got)
		}
		if text, err := os.ReadFile(filepath.Join(o.Root, "emu", envFile)); err != nil || strings.Contains(string(text), "EMU_") {
			t.Errorf("%s: env.sh: %s, %v", what, text, err)
		}
		if status, answer := body(t, http.MethodGet, stack.Endpoint+"/orgs/example-org", "", nil); status != http.StatusServiceUnavailable || !strings.Contains(answer, "emulator-does-not-build") {
			t.Errorf("%s: a call of a plugin: %d %s", what, status, answer)
		}
		if inUse(18090) {
			t.Errorf("%s: something answers as the emulator", what)
		}
	}
	for what, breaks := range map[string]struct{ file, text, says string }{
		"does not compile": {main, "package main\n\nvar x int = \"text\"\n", "main.go:3"},
		"ends at once":     {main, endsAtOnce, "why it ended"},
		"has a bad scope":  {scope, "{}", "scope.json"},
	} {
		whole := put(breaks.file, breaks.text)
		if err := Up(ctx, sys, o); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if text := said.String(); !strings.Contains(text, breaks.says) || !strings.Contains(text, "harness env reload --root ") || strings.Contains(text, "is ready") {
			t.Errorf("%s: up says %s", what, text)
		}
		isBroken(what)
		if err := Reload(ctx, sys, o.Root); err == nil {
			t.Errorf("%s: reload is no failure", what)
		}
		isBroken(what + ", after reload")
		run := exec.CommandContext(ctx, built.harness, "run", "--contract", refemu, "--upstream", "http://127.0.0.1:18090", "--creds", filepath.Join(o.Root, "emu", "creds", "creds.json"), "--out", filepath.Join(t.TempDir(), "out"), "--", "true")
		if out, err := run.CombinedOutput(); run.ProcessState.ExitCode() != 3 || !strings.Contains(string(out), "emulator-does-not-build") {
			t.Errorf("%s: harness run: %v, %s", what, err, out)
		}
		put(breaks.file, whole)
		if err := Reload(ctx, sys, o.Root); err != nil {
			t.Fatalf("%s: repaired: %v", what, err)
		}
		if got := state200(t); got != `{"state":"ready"}` {
			t.Errorf("%s: repaired: %s", what, got)
		}
		// One that ran is gone when the next one ends at once, and the address says so.
		program := put(main, endsAtOnce)
		if Reload(ctx, sys, o.Root) == nil {
			t.Errorf("%s: reload with one that ends at once is no failure", what)
		}
		isBroken(what + ", after it ran")
		put(main, program)
		if err := Down(ctx, sys, o.Root); err != nil {
			t.Fatal(err)
		}
		said.reset()
	}
}
