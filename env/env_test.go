package env

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/e2e/stack"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

func TestOptions(t *testing.T) {
	good := Options{Mode: CCFE2E, Plugin: "plugin-example", Commit: "HEAD", API: "v1.2.3", Agent: "1.2.3-rc1"}
	if err := good.check(); err != nil || good.API != "1.2.3" || good.Emulator != FromImage {
		t.Errorf("%+v, %v", good, err)
	}
	for _, commit := range []string{"main", "feat/one", "89abcdef0123456789abcdef0123456789abcdef"} {
		o := Options{Mode: Emulated, Plugin: "plugin-example", Commit: commit}
		if err := o.check(); err != nil {
			t.Errorf("%s: %v", commit, err)
		}
	}
	for name, tc := range map[string]struct {
		change func(*Options)
		want   string
	}{
		"no such Environment":       {func(o *Options) { o.Mode = "x" }, "emulated or ccf-e2e"},
		"no plugin":                 {func(o *Options) { o.Plugin = "" }, "--plugin"},
		"another repo":              {func(o *Options) { o.Plugin = "plugin-x/../api" }, "--plugin"},
		"no commit":                 {func(o *Options) { o.Commit = "" }, "--commit is missing"},
		"a path":                    {func(o *Options) { o.Commit = "a/../../b" }, "--commit"},
		"a flag":                    {func(o *Options) { o.Commit = "-X" }, "--commit"},
		"a query":                   {func(o *Options) { o.Commit = "main?x=y" }, "--commit"},
		"an unknown source":         {func(o *Options) { o.Emulator = "x" }, "--emulator is"},
		"the stack without one":     {func(o *Options) { o.Emulator = None }, "as an image only"},
		"a folder and an image":     {func(o *Options) { o.EmulatorDir, o.EmulatorImage = "a", "b" }, "exclude each other"},
		"an image that is a flag":   {func(o *Options) { o.EmulatorImage = "--privileged" }, "no name of an image"},
		"an image and a program":    {func(o *Options) { o.HarnessImage, o.HarnessBinary = "a", "b" }, "exclude each other"},
		"no API":                    {func(o *Options) { o.API = "" }, "--api is missing"},
		"an agent that is no tag":   {func(o *Options) { o.Agent = "a b" }, "--agent is no version"},
		"source with an image":      {func(o *Options) { o.Mode, o.Emulator, o.EmulatorImage = Emulated, FromSource, "a" }, "has no use"},
		"no emulator with a folder": {func(o *Options) { o.Mode, o.Emulator, o.EmulatorDir = Emulated, None, "a" }, "has no use"},
	} {
		o := good
		tc.change(&o)
		if err := o.check(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Without an emulator there is no commit, and in a folder or an image it is not needed.
	for _, o := range []Options{{Mode: Emulated, Plugin: "plugin-x", Emulator: None}, {Mode: Emulated, Plugin: "plugin-x", EmulatorDir: "a"}, {Mode: Emulated, Plugin: "plugin-x", Emulator: FromSource}} {
		if err := o.check(); err != nil {
			t.Errorf("%+v: %v", o, err)
		}
	}
}

func testSystem(t *testing.T) (System, *output) {
	said := &output{}
	return System{Environ: os.Environ(), Stderr: io.MultiWriter(said, t.Output()), Self: "/bin/false"}, said
}

// A folder with that name that somebody else filled is left alone.
func TestPrepare(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "emu")
	if err := prepare(dir); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(dir, "creds")); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("creds: %v, %v", info, err)
	}
	for _, name := range []string{"creds/creds.json", "contract/old.json", "reports/kept", "env.sh"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := prepare(dir); err != nil {
		t.Fatal(err)
	}
	for name, kept := range map[string]bool{"creds/creds.json": false, "contract/old.json": false, "env.sh": false, "reports/kept": true} {
		if _, err := os.Stat(filepath.Join(dir, name)); (err == nil) != kept {
			t.Errorf("%s: %v", name, err)
		}
	}
	other := filepath.Join(t.TempDir(), "emu")
	if err := os.MkdirAll(filepath.Join(other, "creds"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := prepare(other); err == nil || !strings.Contains(err.Error(), "did not make") {
		t.Errorf("a folder of somebody else: %v", err)
	}
	link := filepath.Join(t.TempDir(), "emu")
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	if err := prepare(link); err == nil || !strings.Contains(err.Error(), "is not a folder") {
		t.Errorf("a link: %v", err)
	}
}

func TestDownWithoutUp(t *testing.T) {
	sys, said := testSystem(t)
	root := t.TempDir()
	if err := Down(t.Context(), sys, root); err != nil || !strings.Contains(said.String(), filepath.Join("emu", stateFile)+", so nothing is stopped") {
		t.Errorf("%v: %s", err, said)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) > 0 {
		t.Errorf("it left %v, %v", entries, err)
	}
	if err := Reload(t.Context(), sys, root); err == nil || !strings.Contains(err.Error(), "nothing is up") {
		t.Errorf("reload: %v", err)
	}
}

// state.json stands in a folder that others can write to. It makes `down` stop nothing that the harness did not start.
func TestDownWithAStateOfSomebodyElse(t *testing.T) {
	const id = "0123456789ab"
	sys, _ := testSystem(t)
	for name, text := range map[string]string{
		"a container":            `{"id":"` + id + `","containers":["postgres"]}`,
		"one of another start":   `{"id":"` + id + `","containers":["ccf-harness-emulator-ffffffffffff"]}`,
		"an image":               `{"id":"` + id + `","images":["golang:latest"]}`,
		"a project":              `{"id":"` + id + `","project":"other"}`,
		"no id":                  `{"processes":[{"name":"proxy","pid":1}]}`,
		"something that is none": `[]`,
	} {
		root := t.TempDir()
		file := filepath.Join(root, "emu", stateFile)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Down(t.Context(), sys, root); err == nil {
			t.Errorf("%s: no error", name)
		}
		if _, err := os.Stat(file); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A process is stopped when it is the one that was started, and not when only its number is.
func TestProcesses(t *testing.T) {
	s := &state{ID: newID(), dir: t.TempDir()}
	if err := s.start("proxy", "/bin/sh", os.Environ(), "-c", "echo said; sleep 60"); err == nil {
		t.Error("a process that cannot be known again was started")
	}
	if err := s.start("proxy", "/bin/sh", os.Environ(), "-c", "trap 'exit 0' TERM; echo said; while :; do sleep 0.05; done", s.ID); err != nil {
		t.Fatal(err)
	}
	if read, err := readState(s.dir); err != nil || len(read.Processes) != 1 || !read.runs(read.Processes[0]) {
		t.Fatalf("%+v, %v", read, err)
	}
	other := exec.Command("sleep", "60")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	gone := make(chan struct{})
	go func() { _ = other.Wait(); close(gone) }()
	defer func() { _ = other.Process.Kill(); <-gone }()
	own := s.Processes[0]
	s.Processes = append(s.Processes, process{Name: "emulator", PID: other.Process.Pid})
	if err := s.end(t.Context(), "proxy", "emulator"); err != nil || len(s.Processes) != 0 {
		t.Errorf("%+v, %v", s.Processes, err)
	}
	if s.runs(own) {
		t.Error("it still runs")
	}
	select {
	case <-gone:
		t.Error("a process of somebody else was stopped")
	case <-time.After(200 * time.Millisecond): // a signal would have ended it by then
	}
}

// Right after its start a process has no command line for a moment.
func TestAProcessIsKnownAtOnce(t *testing.T) {
	for range 100 {
		s := &state{ID: newID(), dir: t.TempDir()}
		if err := s.start("proxy", "/bin/sh", os.Environ(), "-c", "sleep 0.5; true", s.ID); err != nil {
			t.Fatal(err)
		}
		if !s.runs(s.Processes[0]) {
			t.Fatal("a process that was just started is taken for another one")
		}
	}
}

func TestFreePorts(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	port := l.Addr().(*net.TCPAddr).Port
	noDocker := stack.Docker{Environ: []string{"DOCKER_HOST=unix:///nowhere"}}
	err = freePorts(t.Context(), noDocker, []int{port})
	if _, ok := errors.AsType[*stack.InfraError](err); !ok || !strings.Contains(err.Error(), "are in use") {
		t.Fatalf("got %v", err)
	}
	if _, lookErr := exec.LookPath("lsof"); lookErr == nil && !strings.Contains(err.Error(), "env.test") {
		t.Errorf("it does not say who has it: %v", err)
	}
	every, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = every.Close() }()
	if !inUse(every.Addr().(*net.TCPAddr).Port) {
		t.Error("a program that listens on every address is not seen")
	}
}

// A port from 32768 on can belong to an outgoing connection of any program on Linux, also for a minute after its end.
func TestFixedPorts(t *testing.T) {
	ports := slices.Concat(proxyPorts, emulatorPorts, stackPorts)
	for _, address := range []string{stack.API, stack.Registry, stack.Endpoint, stack.Forward, stack.EmulatorAdmin} {
		if !slices.ContainsFunc(ports, func(port int) bool { return strings.Contains(address, fmt.Sprintf(":%d", port)) }) {
			t.Errorf("%s has a port that is not looked at before a start: %v", address, ports)
		}
	}
	if highest := slices.Max(ports); highest >= 32768 {
		t.Errorf("%d can be the port of an outgoing connection", highest)
	}
}

func TestWriteEnv(t *testing.T) {
	dir := t.TempDir()
	odd := `it's "a" $HOME ` + "`id`"
	if err := writeEnv(dir, map[string]string{"EMU_TOKEN": odd}, map[string]string{"opa": filepath.Join(dir, "tools", "opa-1", "opa"), "gooci": "/usr/bin/gooci"}); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, envFile)
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%v, %v", info, err)
	}
	out, err := exec.Command("sh", "-c", `. "$1"; printf '%s\n%s' "$EMU_TOKEN" "$PATH"`, "sh", file).Output()
	token, path, _ := strings.Cut(string(out), "\n")
	if err != nil || token != odd || !strings.HasPrefix(path, filepath.Join(dir, "tools", "opa-1")+":") || strings.Contains(path, "/usr/bin/gooci") {
		t.Errorf("%q, %q, %v", token, path, err)
	}
}

// A process that stays gets no credential of the task.
func TestBare(t *testing.T) {
	got := bare([]string{"PATH=/bin", "GH_TOKEN=x", "HOME=/h", "PATH_X=y", "SSL_CERT_FILE=/ca"})
	if !slices.Equal(got, []string{"PATH=/bin", "HOME=/h", "SSL_CERT_FILE=/ca"}) {
		t.Errorf("got %v", got)
	}
}

// commands puts scripts in the place of programs.
func commands(t *testing.T, scripts map[string]string) System {
	t.Helper()
	bin := t.TempDir()
	for name, text := range scripts {
		script(t, filepath.Join(bin, name), text)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	sys, _ := testSystem(t)
	sys.Environ = os.Environ()
	return sys
}

func TestDockerThatIsNotThere(t *testing.T) {
	o := Options{Mode: Emulated, Root: t.TempDir(), Plugin: "plugin-x", Commit: "HEAD"}
	sys, _ := testSystem(t)
	for name, tc := range map[string]struct {
		sys  func() System
		want string
	}{
		"not installed": {func() System { t.Setenv("PATH", t.TempDir()); return sys }, "docker is not installed"},
		"not running": {func() System {
			return commands(t, map[string]string{"docker": "echo Cannot connect to the Docker daemon >&2; exit 1"})
		}, "docker does not answer. Is it started? docker version: Cannot connect"},
		"no compose": {func() System {
			return commands(t, map[string]string{"docker": `[ "$1" = version ] && echo arm64 && exit 0; exit 1`})
		}, "no compose plugin"},
	} {
		err := Up(t.Context(), tc.sys(), o)
		if _, ok := errors.AsType[*stack.InfraError](err); !ok || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(o.Root, "emu")); err == nil {
		t.Error("something was written")
	}
}

func TestTree(t *testing.T) {
	const tree = "0123456789abcdef0123456789abcdef01234567"
	for name, tc := range map[string]struct {
		gh, want string
		infra    bool
	}{
		"there":               {`[ "$*" = "api repos/compliance-framework/plugin-x/git/trees/feat/one" ] && echo '{"tree":[{"path":"emulator","type":"tree","sha":"` + tree + `"}]}'`, "", false},
		"an unknown commit":   {`echo "gh: No commit found (HTTP 422)" >&2; exit 1`, "no commit or branch feat/one", false},
		"an unknown repo":     {`echo "gh: Not Found (HTTP 404)" >&2; exit 1`, "no commit or branch feat/one", false},
		"no folder":           {`echo '{"tree":[{"path":"README.md","type":"blob","sha":"` + tree + `"}]}'`, "has no emulator at feat/one", false},
		"a file of that name": {`echo '{"tree":[{"path":"emulator","type":"blob","sha":"` + tree + `"}]}'`, "has no emulator at feat/one", false},
		"a hash that is none": {`echo '{"tree":[{"path":"emulator","type":"tree","sha":"../../x"}]}'`, "has no emulator at feat/one", false},
		"not signed in":       {`echo "gh auth login" >&2; exit 4`, "gh auth login", true},
		"no JSON":             {`echo hello`, "no JSON", true},
	} {
		u := &up{System: commands(t, map[string]string{"gh": tc.gh}), Options: Options{Plugin: "plugin-x", Commit: "feat/one"}}
		got, err := u.tree(t.Context())
		_, infra := errors.AsType[*stack.InfraError](err)
		if tc.want == "" && (err != nil || got != tree) || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) || infra != tc.infra {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

// An image that is late is waited for, and the wait has an end.
func TestPull(t *testing.T) {
	counter := filepath.Join(t.TempDir(), "n")
	u := &up{System: commands(t, map[string]string{"docker": `[ "$1" = image ] && exit 1
echo x >> ` + counter + `
[ $(wc -l < ` + counter + `) -ge 3 ] || { echo not found >&2; exit 1; }`})}
	u.d, u.pullPatience, u.pullInterval = u.docker(), time.Minute, time.Millisecond
	if err := u.pull(t.Context(), "x/y:tree-1"); err != nil {
		t.Error(err)
	}
	u.System = commands(t, map[string]string{"docker": `echo not found >&2; exit 1`})
	u.d, u.pullPatience, u.pullInterval = u.docker(), 300*time.Millisecond, 50*time.Millisecond
	err := u.pull(t.Context(), "x/y:tree-1")
	if _, ok := errors.AsType[*stack.InfraError](err); !ok || !strings.Contains(err.Error(), "x/y:tree-1 is not there after 300ms") || !strings.Contains(err.Error(), "not found") {
		t.Errorf("got %v", err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := u.pull(ended, "x/y:tree-1"); !errors.Is(err, context.Canceled) {
		t.Errorf("one that was stopped: %v", err)
	}
}

func TestTheProgramForTheProxy(t *testing.T) {
	text := filepath.Join(t.TempDir(), "harness")
	script(t, text, "true")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	u := &up{System: System{Self: text}, arch: "arm64"}
	if err := u.harnessImage(); err == nil || !strings.Contains(err.Error(), "is no release") {
		t.Errorf("a build that is no release: %v", err)
	}
	u.HarnessBinary = text
	if err := u.harnessImage(); err == nil || !strings.Contains(err.Error(), "no program for Linux") {
		t.Errorf("a script: %v", err)
	}
	if runtime.GOOS != "linux" {
		if err := runsOnLinux(self, "arm64"); err == nil {
			t.Error("a program for this machine is taken")
		}
	}
	u = &up{Options: Options{Harness: "v1.2.3"}}
	if err := u.harnessImage(); err != nil || u.HarnessImage != "ghcr.io/compliance-framework/ccf-plugin-harness:1.2.3" {
		t.Errorf("a release: %s, %v", u.HarnessImage, err)
	}
}

// A subset that is not committed is built in a copy when the folder is read-only.
func TestFetched(t *testing.T) {
	source := t.TempDir()
	if err := files.Write(source, "spec/a.json", []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	var asked []string
	u := &up{state: &state{dir: t.TempDir()}}
	u.Fetch = func(_ context.Context, dir string) error {
		if asked = append(asked, dir); dir == source {
			return &os.PathError{Op: "open", Path: "x", Err: os.ErrPermission}
		}
		return nil
	}
	got, err := u.fetched(t.Context(), source)
	if want := filepath.Join(u.state.dir, "contract"); err != nil || got != want || !slices.Equal(asked, []string{source, want}) {
		t.Errorf("%s, %v, %v", got, asked, err)
	}
	if _, err := os.Stat(filepath.Join(got, "spec", "a.json")); err != nil {
		t.Error(err)
	}
	u.Fetch = func(context.Context, string) error { return errors.New("another") }
	if _, err := u.fetched(t.Context(), source); err == nil || err.Error() != "another" {
		t.Errorf("another error: %v", err)
	}
}

func TestAwait(t *testing.T) {
	ready := false
	ask := func(context.Context) error {
		if !ready {
			ready = true
			return errors.New("not yet")
		}
		return nil
	}
	never := func(context.Context) error { return errors.New("another program") }
	sys, _ := testSystem(t)
	sys.startPatience = 300 * time.Millisecond
	u := &up{System: sys, state: &state{ID: newID(), dir: t.TempDir()}}
	if err := u.await(t.Context(), "the proxy", "proxy", ask); err != nil {
		t.Error(err)
	}
	if err := u.await(t.Context(), "the proxy", "proxy", never); !isInfra(err) || !strings.Contains(err.Error(), "does not answer after 300ms: another program") {
		t.Errorf("one that is not there: %v", err)
	}
	if err := u.state.start("proxy", "/bin/sh", os.Environ(), "-c", "echo why it ended", u.state.ID); err != nil {
		t.Fatal(err)
	}
	for u.state.runs(u.state.Processes[0]) {
		time.Sleep(10 * time.Millisecond)
	}
	for name, ask := range map[string]func(context.Context) error{"no answer": never, "an answer": ask} {
		if err := u.await(t.Context(), "the proxy", "proxy", ask); !isInfra(err) || !strings.Contains(err.Error(), "has ended. The end of its log:\nwhy it ended") {
			t.Errorf("one that ended, with %s: %v", name, err)
		}
	}
}

// Only an Environment without an emulator has such a state. A proxy that is ready has none, and neither has another program.
func TestStateAt(t *testing.T) {
	var answer string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, answer) }))
	defer server.Close()
	for text, want := range map[string]string{`{"state":"no-emulator"}`: StateNone, `{"state":"emulator-does-not-build"}`: StateBroken, `{"state":"ready"}`: "", `{"state":"<b>"}`: "", "hello": ""} {
		answer = text
		if got := StateAt(t.Context(), server.URL); got != want {
			t.Errorf("%s: %q", text, got)
		}
	}
	server.Close()
	if got := StateAt(t.Context(), server.URL); got != "" {
		t.Errorf("nobody answers: %q", got)
	}
	if err := NoEmulator(t.Context(), newID(), "ready"); err == nil {
		t.Error("the stand-in takes the state of a proxy")
	}
}

// The folder is at fault for what is wrong in it, and not for a network that is away.
func TestWhoIsAtFault(t *testing.T) {
	for name, tc := range map[string]struct {
		fetch  error
		broken bool
		want   string
	}{
		"a bad specification": {errors.New("rest.json: is empty"), true, "the specifications of"},
		"no contract files":   {nil, true, "the contract files of"},
		"no network":          {&specs.UnreachableError{Err: errors.New("x")}, false, ""},
	} {
		u := &up{state: &state{dir: t.TempDir(), Reload: &reload{Source: t.TempDir()}}}
		u.Fetch = func(context.Context, string) error { return tc.fetch }
		_, _, err := u.buildSource(t.Context())
		if _, broken := errors.AsType[*brokenError](err); err == nil || broken != tc.broken || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Another program can answer at the fixed addresses, and it can be an Environment too.
func TestOwnAnswers(t *testing.T) {
	const ready = `{"state":"ready"}`
	for name, tc := range map[string]struct {
		run, nothing, header, answer string
		own                          bool
	}{
		"the proxy of this start":          {"r-1", "", "r-1", ready, true},
		"that of another start":            {"r-1", "", "r-2", ready, false},
		"one that does not say its run":    {"r-1", "", "", ready, false},
		"the proxy of a stack":             {"", "", "r-3", ready, true},
		"no emulator, where one is wanted": {"r-1", "", "r-1", `{"state":"no-emulator"}`, false},
		"no emulator":                      {"1", StateNone, "1", `{"state":"no-emulator"}`, true},
		"no emulator of another start":     {"1", StateNone, "2", `{"state":"no-emulator"}`, false},
		"a web page":                       {"", "", "", "<html>", false},
	} {
		u := &up{run: tc.run, nothing: tc.nothing}
		if err := u.isOwn(http.Header{contract.RunHeader: {tc.header}}, []byte(tc.answer)); (err == nil) != tc.own {
			t.Errorf("%s: %v", name, err)
		}
	}
	file := filepath.Join(t.TempDir(), "creds.json")
	if err := sameStart([]byte(`{"instance":"a"}`), file); err == nil || !strings.Contains(err.Error(), "has not written its credentials") {
		t.Errorf("an emulator before this one has written: %v", err)
	}
	put := func(text string) {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(`{"instance":"a","token":"t"}`)
	for answer, own := range map[string]bool{`{"instance":"a","plugin":"x"}`: true, `{"instance":"b"}`: false, `{}`: false, "hello": false} {
		if err := sameStart([]byte(answer), file); (err == nil) != own {
			t.Errorf("an emulator that says %s: %v", answer, err)
		}
	}
	put(`{"token":"t"}`)
	if err := sameStart([]byte(`{"plugin":"x"}`), file); err != nil {
		t.Errorf("an older kit: %v", err)
	}
}

// A run of harness e2e run has the stack to itself.
func TestDownUnderARun(t *testing.T) {
	sys := commands(t, map[string]string{"docker": "exit 0"})
	root := t.TempDir()
	s := &state{ID: newID(), Mode: CCFE2E, Project: stack.Project, dir: filepath.Join(root, "emu")}
	if err := errors.Join(os.Mkdir(s.dir, 0o755), s.save()); err != nil {
		t.Fatal(err)
	}
	release, err := stack.Lock(root, "harness e2e run, for a test")
	if err != nil {
		t.Fatal(err)
	}
	if err := Down(t.Context(), sys, root); !isInfra(err) || !strings.Contains(err.Error(), "in use by harness e2e run, for a test. Nothing was stopped") {
		t.Errorf("got %v", err)
	}
	if err := errors.Join(release(), Down(t.Context(), sys, root)); err != nil {
		t.Errorf("after it: %v", err)
	}
	if old, err := readState(s.dir); err != nil || old != nil {
		t.Errorf("%+v, %v", old, err)
	}
}

// Without state.json `down` stops nothing, and still leaves a run at work its credentials.
func TestDownWithoutAStateUnderARun(t *testing.T) {
	sys, _ := testSystem(t)
	root := t.TempDir()
	dir := filepath.Join(root, "emu")
	if err := prepare(dir); err != nil {
		t.Fatal(err)
	}
	leaveSecrets(t, dir)
	release, err := stack.Lock(root, "harness e2e run, for a test")
	if err != nil {
		t.Fatal(err)
	}
	if err := Down(t.Context(), sys, root); !isInfra(err) || !strings.Contains(err.Error(), "in use by harness e2e run, for a test. Nothing was stopped") {
		t.Errorf("got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "creds", "creds.json")); err != nil {
		t.Errorf("the credentials of the run: %v", err)
	}
	if err := errors.Join(release(), Down(t.Context(), sys, root)); err != nil {
		t.Errorf("after it: %v", err)
	}
	noSecrets(t, dir)
}

func TestLock(t *testing.T) {
	root := t.TempDir()
	unlock, err := lock(root)
	if err != nil {
		t.Fatal(err)
	}
	sys, _ := testSystem(t)
	for name, err := range map[string]error{"down": Down(t.Context(), sys, root), "reload": Reload(t.Context(), sys, root)} {
		if !isInfra(err) || !strings.Contains(err.Error(), "another harness env works on ") {
			t.Errorf("%s: %v", name, err)
		}
	}
	unlock()
	if err := Down(t.Context(), sys, root); err != nil {
		t.Errorf("after it: %v", err)
	}
	if unlock, err = lock(filepath.Join(root, "none")); err != nil {
		t.Fatal(err)
	}
	unlock()
}

// `down` uses the engine that `up` took, whatever is installed now. A state without one is of docker.
func TestDownTakesTheEngineOfUp(t *testing.T) {
	for engine, want := range map[string]string{"": "docker", stack.DockerEngine: "docker", stack.ContainerEngine: "container"} {
		log := filepath.Join(t.TempDir(), "calls")
		say := func(name, out string) string { return "echo " + name + " >> " + log + "; echo '" + out + "'" }
		sys := commands(t, map[string]string{"docker": say("docker", ""), "container": say("container", "[]")})
		sys.Environ = append(sys.Environ, "HARNESS_ENGINE=podman")
		root := t.TempDir()
		dir := filepath.Join(root, "emu")
		if err := prepare(dir); err != nil {
			t.Fatal(err)
		}
		id := newID()
		if err := (&state{Mode: Emulated, Engine: engine, ID: id, Containers: []string{stack.ContainerPrefix + "emulator-" + id}, dir: dir}).save(); err != nil {
			t.Fatal(err)
		}
		if err := Down(t.Context(), sys, root); err != nil {
			t.Errorf("%q: %v", engine, err)
		}
		data, _ := os.ReadFile(log)
		if got := slices.Compact(strings.Fields(string(data))); !slices.Equal(got, []string{want}) {
			t.Errorf("with %q it called %v", engine, got)
		}
	}
}

// secretFiles are what a start that was killed at any moment can leave with a secret.
var secretFiles = []string{"private/1/environ", "private/2/creds/creds.json", "creds/creds.json", "creds/app-key.pem", "creds/client/client.json", "stack.json", ".stack.json.tmp", "env.sh", ".env.sh.tmp", ".state.json.tmp"}

func leaveSecrets(t *testing.T, dir string) {
	t.Helper()
	for _, name := range secretFiles {
		file := filepath.Join(dir, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o700), os.WriteFile(file, []byte("a secret"), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
}

func noSecrets(t *testing.T, dir string) {
	t.Helper()
	for _, name := range secretFiles {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is left: %v", name, err)
		}
	}
}

// `down` and the next `up` take every file with a secret away, whatever moment the start was killed at. Without state.json
// too, and only in a folder of the harness.
func TestSecretsOfAStartThatWasKilled(t *testing.T) {
	sys := commands(t, map[string]string{"docker": "exit 0", "container": "echo '[]'"})
	for name, s := range map[string]*state{"no state": nil, "emulated": {Mode: Emulated}, "a stack": {Mode: CCFE2E, Project: stack.Project}, "a stack on container": {Mode: CCFE2E, Project: stack.Project, Engine: stack.ContainerEngine}} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "emu")
			if err := prepare(dir); err != nil {
				t.Fatal(err)
			}
			leaveSecrets(t, dir)
			if s != nil {
				s.ID, s.dir = newID(), dir
				if err := s.save(); err != nil {
					t.Fatal(err)
				}
				leaveSecrets(t, dir)
			}
			if err := Down(t.Context(), sys, root); err != nil {
				t.Fatal(err)
			}
			noSecrets(t, dir)
		})
	}
	dir := filepath.Join(t.TempDir(), "emu")
	if err := prepare(dir); err != nil {
		t.Fatal(err)
	}
	leaveSecrets(t, dir)
	if err := prepare(dir); err != nil {
		t.Fatal(err)
	}
	noSecrets(t, dir)
	root := t.TempDir()
	leaveSecrets(t, filepath.Join(root, "emu"))
	if err := Down(t.Context(), sys, root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "emu", "creds", "creds.json")); err != nil {
		t.Errorf("a folder of somebody else: %v", err)
	}
}

// The container of a copy is in state.json before it is there, so `down` removes the one of a command that was killed.
func TestACopyIsWrittenDown(t *testing.T) {
	for _, engine := range []string{stack.DockerEngine, stack.ContainerEngine} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			dir, log := filepath.Join(root, "emu"), filepath.Join(root, "log")
			if err := prepare(dir); err != nil {
				t.Fatal(err)
			}
			s := &state{Mode: Emulated, Engine: engine, ID: newID(), dir: dir}
			name := s.name("copy")
			sys := commands(t, map[string]string{engine: `[ "$1" != list ] || echo '[{"id":"` + name + `"}]'; echo "$*" >> '` + log + `'; case "$1" in create|run) cp '` + dir + `/state.json' '` + root + `/then'; exit 1;; esac`})
			d, err := stack.EngineOf(engine, sys.Environ)
			if err != nil {
				t.Fatal(err)
			}
			u := &up{System: sys, state: s, d: d}
			for range 2 { // the name is there once
				if err := u.copyOut(t.Context(), "image:1", "/contract/.", filepath.Join(dir, "contract")); err == nil {
					t.Fatal("no error")
				}
			}
			if then, err := os.ReadFile(filepath.Join(root, "then")); err != nil || strings.Count(string(then), name) != 1 {
				t.Errorf("as it started, state.json was %s, %v", then, err)
			}
			_ = os.Remove(log)
			if err := Down(t.Context(), sys, root); err != nil {
				t.Fatal(err)
			}
			if did, _ := os.ReadFile(log); !strings.Contains(string(did), "--force") || !strings.Contains(string(did), name) {
				t.Errorf("down did %s", did)
			}
		})
	}
}

// With docker the emulator can put a link in the place of its credentials.
func TestCredentialsThatAreALink(t *testing.T) {
	outside, link := filepath.Join(t.TempDir(), "other.json"), filepath.Join(t.TempDir(), "creds.json")
	if err := errors.Join(os.WriteFile(outside, []byte(`{"instance":"i"}`), 0o600), os.Symlink(outside, link)); err != nil {
		t.Fatal(err)
	}
	if err := sameStart([]byte(`{"instance":"i"}`), outside); err != nil {
		t.Error(err)
	}
	if err := sameStart([]byte(`{"instance":"i"}`), link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("got %v", err)
	}
}

func TestTheEngineIsAskedFor(t *testing.T) {
	sys := commands(t, map[string]string{"docker": "echo arm64", "container": `[ "$1" = --version ] && echo "container CLI version 1.7.1" && exit 0; echo "Error: XPC connection error" >&2; exit 1`})
	o := Options{Mode: Emulated, Root: t.TempDir(), Plugin: "plugin-x", Commit: "HEAD", Engine: stack.ContainerEngine}
	err := Up(t.Context(), sys, o)
	if _, ok := errors.AsType[*stack.InfraError](err); !ok || !strings.Contains(err.Error(), "container system start") {
		t.Errorf("one that is off: %v", err)
	}
	o.Engine = "podman"
	if err := Up(t.Context(), sys, o); err == nil || !strings.Contains(err.Error(), "docker or container") {
		t.Errorf("one that is none: %v", err)
	}
}
