package stack

import (
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/compliance-framework/ccf-plugin-harness/internal/google"
	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refaws"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
)

func TestMain(m *testing.M) {
	if dir := os.Getenv(fakeEnv); dir != "" {
		os.Exit(runFake(dir, os.Args[1:]))
	}
	offline.Main(m)
}

type service struct {
	Image       string
	Labels      map[string]string
	Ports       []string
	User        string
	Environment map[string]string
	Networks    map[string]struct{ Aliases []string }
	Volumes     []struct {
		Target   string
		ReadOnly bool `yaml:"read_only"`
	}
}

func readCompose(t *testing.T) map[string]service {
	t.Helper()
	services, _ := readNetworks(t)
	return services
}

// readNetworks gives the services, and which networks have no way out.
func readNetworks(t *testing.T) (map[string]service, map[string]bool) {
	t.Helper()
	var file struct {
		Name     string
		Services map[string]service
		Networks map[string]struct {
			Internal bool
			Labels   map[string]string
		}
	}
	if err := yaml.Unmarshal(regexp.MustCompile(`\$\{HARNESS_E2E_[A-Z]+_HOST:-([a-z.]+)\}`).ReplaceAll(composeYAML, []byte("$1")), &file); err != nil {
		t.Fatal(err)
	}
	closed := map[string]bool{}
	for name, n := range file.Networks {
		if closed[name] = n.Internal; n.Labels[StartLabel] == "" {
			t.Errorf("the network %s has no label of its start, so down would leave it", name)
		}
	}
	if file.Name != Project {
		t.Errorf("the project is %s", file.Name)
	}
	return file.Services, closed
}

// The agent is in a network without a way out alone, and what it talks to is there under the name that it has for it. What has a
// port on this machine is in one with a way out too: docker publishes none of a container that has no other.
func TestTheAgentHasNoWayOut(t *testing.T) {
	services, closed := readNetworks(t)
	in := func(name string) (out []string) {
		if services[name].Networks == nil {
			return []string{"default"}
		}
		return sortedKeys(services[name].Networks)
	}
	its := in("agent")
	if len(its) != 1 || !closed[its[0]] {
		t.Fatalf("the agent is in %v, and closed are %v", its, closed)
	}
	for _, address := range []string{AgentAPI, "http://" + AgentRegistry, AgentEndpoint, AgentForward} {
		at, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		name, _, _ := strings.Cut(at.Hostname(), ".")
		if s := services[name]; !slices.Contains(in(name), its[0]) || name != at.Hostname() && !slices.Contains(s.Networks[its[0]].Aliases, at.Hostname()) {
			t.Errorf("the agent does not find %s: %s is in %v", at.Hostname(), name, s.Networks)
		}
	}
	for name, s := range services {
		if len(s.Ports) > 0 && !slices.ContainsFunc(in(name), func(n string) bool { return !closed[n] }) {
			t.Errorf("nobody gets to the ports of %s", name)
		}
	}
}

// Nothing of the stack can be reached from another machine, and the constants of the package are its addresses.
func TestPorts(t *testing.T) {
	all := ""
	for name, s := range readCompose(t) {
		if s.Labels[StartLabel] != "${HARNESS_E2E_START:?}" {
			t.Errorf("%s has no label of its start, so down would leave it", name)
		}
		for _, port := range s.Ports {
			if !strings.HasPrefix(port, "127.0.0.1:") {
				t.Errorf("%s publishes %s", name, port)
			}
			all += port + " "
		}
	}
	for _, address := range []string{API, Registry, Endpoint, Forward, EmulatorAdmin} {
		port := regexp.MustCompile(`:(\d+)`).FindStringSubmatch(strings.TrimPrefix(address, "http:"))[1]
		if !strings.Contains(all, "127.0.0.1:"+port+":") {
			t.Errorf("no service publishes %s", address)
		}
	}
}

// The agent has the trap, the exceptions from it and three read-only mounts.
func TestTheAgentsContainer(t *testing.T) {
	agent := readCompose(t)["agent"]
	for name, want := range google.Variables(strings.TrimPrefix(AgentForward, "http://")) {
		if agent.Environment[name] != want {
			t.Errorf("%s is %q, want %q", name, agent.Environment[name], want)
		}
	}
	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"} {
		if agent.Environment[name] != AgentForward || agent.Environment[strings.ToLower(name)] != AgentForward {
			t.Errorf("%s is %q", name, agent.Environment[name])
		}
	}
	if direct := strings.Split(agent.Environment["NO_PROXY"], ","); !slices.Contains(direct, "proxy") || !slices.Contains(direct, "api") || !slices.Contains(direct, "localhost") {
		t.Errorf("NO_PROXY is %v", direct)
	}
	if agent.Environment["SSL_CERT_FILE"] != AgentCA {
		t.Error("the agent does not trust the proxy")
	}
	var targets []string
	for _, v := range agent.Volumes {
		if targets = append(targets, v.Target); !v.ReadOnly {
			t.Errorf("%s can be written", v.Target)
		}
	}
	if !slices.Equal(targets, []string{AgentConfig, AgentCreds, AgentCA}) {
		t.Errorf("the mounts are %v", targets)
	}
}

func TestFixture(t *testing.T) {
	f, err := newFixture(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	other, err := newFixture(time.Now())
	if err != nil || other.control == f.control || other.plan == f.plan {
		t.Errorf("two are the same: %v", err)
	}
	for _, name := range []string{"catalog", "profile", "system-security-plan"} {
		var document map[string]struct {
			UUID     string
			Metadata struct{ Title string }
		}
		if err := json.Unmarshal(f.documents[name], &document); err != nil || document[name].Metadata.Title != fixtureTitle || !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(document[name].UUID) {
			t.Errorf("%s: %+v, %v", name, document, err)
		}
		if !strings.Contains(string(f.documents[name]), f.control) {
			t.Errorf("%s does not have the control", name)
		}
	}
	data, err := json.Marshal(f.filter("plugin-x"))
	if want := `{"controls":["` + f.control + `"],"filter":{"scope":{"condition":{"label":"_plugin","operator":"=","value":"plugin-x"}}},"name":"harness fixture"}`; err != nil || string(data) != want {
		t.Errorf("the filter is %s, %v", data, err)
	}
}

func TestOpenWithoutAStack(t *testing.T) {
	root := t.TempDir()
	notUp := func(what, want string) {
		t.Helper()
		_, err := Open(t.Context(), root)
		if e, ok := errors.AsType[*NotUpError](err); !ok || !strings.Contains(e.Error(), want) || !strings.Contains(e.Error(), "harness env up ccf-e2e --root ") {
			t.Errorf("%s: %v", what, err)
		}
	}
	notUp("nothing", "it has none")
	if err := os.Mkdir(filepath.Join(root, "emu"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := New(Stack{Root: root, Plugin: "plugin-x"}, Docker{})
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(s.Dir(), stackFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("its file: %v, %v", info, err)
	}
	left := func(what string) {
		t.Helper()
		_, err := Open(t.Context(), root)
		if err == nil || !regexp.MustCompile(`Run harness env down --root .*, and then harness env up ccf-e2e --root `).MatchString(err.Error()) {
			t.Errorf("%s: %v", what, err) // `up` alone refuses what is still there
		}
	}
	notUp("half a start", "did not come to an end")
	left("half a start")
	if err := os.WriteFile(filepath.Join(s.Dir(), stackFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	notUp("a file that is broken", "cannot be read")
	left("a file that is broken")
}

// The names that a caller gives go into paths and command lines.
func TestNamesOfRuns(t *testing.T) {
	s := New(Stack{Root: t.TempDir()}, Docker{})
	for _, name := range []string{"", "../x", "a/b", "-x", "a b", "a.b", strings.Repeat("a", 101)} {
		if err := s.StartProxy(t.Context(), name, proxy.ModeEndpoint); err == nil || !strings.Contains(err.Error(), "is no name for a run") {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := s.StopProxy(t.Context()); err == nil {
		t.Error("a proxy that was never started was stopped")
	}
}

func fakeDocker(t *testing.T, text string) Docker {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	return Docker{Environ: append(os.Environ(), "COMPOSE_PROJECT_NAME=other", "COMPOSE_FILE=other.yaml")}
}

// The user's own settings of compose are for other projects.
func TestCompose(t *testing.T) {
	log := filepath.Join(t.TempDir(), "log")
	s := New(Stack{Root: "/r", Agent: Agent{ClientSecret: "a secret"}}, fakeDocker(t, `echo "$*" >> `+log+`; env | grep -E '^(COMPOSE|HARNESS_E2E_(DIR|RUN|EMULATOR_ARGS))' >> `+log))
	if err := s.engine.(Docker).compose(t.Context(), s, Streams{}, nil, "stop", "proxy"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(log)
	text := string(got)
	if err != nil || !strings.HasPrefix(text, "compose --progress=quiet --project-name="+Project+" --project-directory=/r/emu --file=/r/emu/compose.yaml --env-file=/dev/null stop proxy\n") ||
		strings.Contains(text, "COMPOSE") || !strings.Contains(text, "HARNESS_E2E_DIR=/r/emu\n") || strings.Contains(text, "a secret") {
		t.Errorf("%s, %v", got, err)
	}
}

// What docker says goes into an error, and what it was given does not: that can be a password.
func TestDockerErrors(t *testing.T) {
	d := fakeDocker(t, "echo it says why >&2; exit 5")
	_, err := d.Run(t.Context(), "compose", "--file=x", "exec", "-T", "api", "--password", "a secret")
	if _, ok := errors.AsType[*InfraError](err); !ok || err.Error() != "docker compose exec: it says why" {
		t.Errorf("got %v", err)
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := d.Answers(t.Context()); err == nil || err.Error() != "docker is not installed, or not on the PATH" {
		t.Errorf("without docker: %v", err)
	}
}

func TestRedact(t *testing.T) {
	s := New(Stack{Admin: Admin{Password: "p1"}, Agent: Agent{ClientSecret: "p2"}, Settings: Settings{JWTSecret: "p3", DatabasePassword: "p4"}}, Docker{})
	if got := s.redact("p1 p2 p3 p4 rest"); got != "[hidden] [hidden] [hidden] [hidden] rest" {
		t.Errorf("got %s", got)
	}
	if got := New(Stack{}, Docker{}).redact("text"); got != "text" {
		t.Errorf("without secrets: %s", got)
	}
}

// A tool on the PATH counts only with the pinned version, and one that was installed before is taken again.
func TestTools(t *testing.T) {
	bin, dir := t.TempDir(), t.TempDir()
	put := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put(filepath.Join(bin, "opa"), `[ "$1" = version ] && echo "Version: 1.21.3"`)
	put(filepath.Join(bin, "goreleaser"), `[ "$1" = --version ] && echo "GitVersion:    2.20.60"`)
	put(filepath.Join(bin, "gooci"), "echo 10.0.12")
	put(filepath.Join(bin, "go"), `echo "$*" > `+filepath.Join(dir, "asked")+`; [ "$2" = github.com/goreleaser/goreleaser/v2@v2.20.6 ] || exit 1; echo built > "$GOBIN/goreleaser"`)
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	tools := Tools{Environ: os.Environ(), Dir: dir, Log: t.Output()}
	want := map[string]string{"opa": filepath.Join(bin, "opa"), "goreleaser": filepath.Join(dir, "goreleaser-2.20.6", "goreleaser")}
	for range 2 {
		if got, err := tools.Get(t.Context(), "opa", "goreleaser"); err != nil || !maps.Equal(got, want) {
			t.Errorf("got %v, %v", got, err)
		}
		if err := os.Remove(filepath.Join(bin, "go")); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	if _, err := tools.Get(t.Context(), "gooci"); err == nil || !strings.Contains(err.Error(), "gooci 0.0.12 is not on the PATH") {
		t.Errorf("another version, and nothing to build it with: %v", err)
	}
}

func TestEmulatorArgs(t *testing.T) {
	for level, want := range map[string]string{"": "", "info": "", "debug": "--log-level=debug"} {
		if got := EmulatorArgs(level); got != want {
			t.Errorf("%s: %s", level, got)
		}
	}
}

// Every request of the package stays on this machine, and has the token of the API's admin at most.
func TestDialHere(t *testing.T) {
	for _, address := range []string{"192.0.2.1:80", "api.example.com:443", "[2001:db8::1]:80"} {
		if _, err := dialHere(t.Context(), "tcp", address); err == nil || !strings.Contains(err.Error(), "is not this machine") {
			t.Errorf("%s: %v", address, err)
		}
	}
}

// A client that signs a JWT gets a file whose token address is the one that it can reach.
func TestVariablesOfAClientWithAFile(t *testing.T) {
	creds := filepath.Join(t.TempDir(), "creds.json")
	s, err := kit.New(refgrpc.Contract, kit.WithCredsFile(creds))
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Handler() // it writes the file
	for url, seen := range map[string]string{AgentEndpoint: AgentCreds, Endpoint: filepath.Dir(creds)} {
		got, err := Variables("../../internal/refgrpc", creds, url, proxy.ModeEndpoint, "client", seen)
		if err != nil {
			t.Fatal(err)
		}
		if got["EMU_GRPC_ENDPOINT"] != strings.TrimPrefix(url, "http://") || got["GOOGLE_APPLICATION_CREDENTIALS"] != seen+"/client/service-account.json" {
			t.Errorf("%s: %v, %v", url, got["EMU_GRPC_ENDPOINT"], got["GOOGLE_APPLICATION_CREDENTIALS"])
		}
		file := filepath.Join(filepath.Dir(creds), "client", "service-account.json")
		data, err := os.ReadFile(file)
		if info, _ := os.Stat(file); err != nil || !strings.Contains(string(data), `"`+url+`/token"`) || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: the file does not lead there: %v", url, err)
		}
		// A client whose hosts are fixed has the vendor's own address in that file, as with harness policy check, and the others stay.
		fixed, err := Variables("../../internal/refgrpc", creds, url, proxy.ModeForward, "client", seen)
		if err != nil || !maps.Equal(fixed, got) {
			t.Errorf("%s: with a fixed address the variables are others: %v", url, err)
		}
		if data, err = os.ReadFile(file); err != nil || !strings.Contains(string(data), `"https://auth.depot.example.com/token"`) {
			t.Errorf("%s: with a fixed address the file does not lead to the vendor: %v", url, err)
		}
	}
}

// What a command says in both ways can go to one place, and nothing of it is lost.
// With docker the emulator writes in the same folder: a link that it puts there leads to nothing outside of it.
func TestVariablesFollowNoLink(t *testing.T) {
	creds, outside := filepath.Join(t.TempDir(), "creds.json"), t.TempDir()
	s, err := kit.New(refgrpc.Contract, kit.WithCredsFile(creds))
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Handler()
	if err := os.Symlink(outside, filepath.Join(filepath.Dir(creds), "client")); err != nil {
		t.Fatal(err)
	}
	if _, err := Variables("../../internal/refgrpc", creds, Endpoint, proxy.ModeEndpoint, "client", "/seen"); err == nil {
		t.Error("it went through the link")
	}
	if left, _ := os.ReadDir(outside); len(left) > 0 {
		t.Errorf("outside there is now %v", left)
	}
}

func TestBothOutputsInOnePlace(t *testing.T) {
	d := fakeDocker(t, "echo wrong >&2; sleep 0.05; echo right")
	var out strings.Builder
	if err := d.Stream(t.Context(), Streams{Out: &out, Err: &out}, "x"); err != nil || out.String() != "wrong\nright\n" {
		t.Errorf("%q, %v", out.String(), err)
	}
}

// A plugin finds a service of AWS by variables alone, so its container has them, with the key of the emulator that runs.
func TestTheVariablesForAWS(t *testing.T) {
	s := stackAt(t.TempDir(), Container{})
	if err := s.readAWS(); err != nil || s.aws.AccessKeyID != "" {
		t.Fatalf("an emulator that has written nothing has the key %q, %v", s.aws.AccessKeyID, err)
	}
	if err := os.MkdirAll(filepath.Dir(s.CredsFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := kit.New(refaws.Contract, kit.WithCredsFile(s.CredsFile())); err != nil {
		t.Fatal(err)
	}
	if err := s.readAWS(); err != nil {
		t.Fatal(err)
	}
	all, err := readServices(s.values())
	if err != nil {
		t.Fatal(err)
	}
	got := all["agent"].Environment
	if got["AWS_ENDPOINT_URL"] != AgentEndpoint || got["AWS_ACCESS_KEY_ID"] == "" || got["AWS_ACCESS_KEY_ID"] != s.aws.AccessKeyID || got["AWS_SECRET_ACCESS_KEY"] != s.aws.SecretAccessKey {
		t.Error("the agent does not have the key of the emulator, or not the address of the proxy")
	}
	if text := s.redact("a " + s.aws.SecretAccessKey); text != "a [hidden]" {
		t.Error("a log has the secret")
	}
	s.must(t, os.CopyFS(s.ContractDir(), refaws.Contract))
	want, err := Variables(s.ContractDir(), s.CredsFile(), AgentEndpoint, proxy.ModeEndpoint, "agent", AgentCreds)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range want { // as in harness run
		if strings.HasPrefix(name, "AWS_") && got[name] != value {
			t.Errorf("%s differs from harness run", name)
		}
	}
}
