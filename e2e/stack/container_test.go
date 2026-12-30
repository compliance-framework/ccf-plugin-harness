package stack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// onContainer is a stack on the fake, with the files that `up` makes before it starts one.
func onContainer(t *testing.T) (*Stack, Container, string) {
	t.Helper()
	c, dir := fakeContainer(t)
	root := t.TempDir()
	for name, text := range map[string]string{"contract/scope.json": "{}", "reports/.keep": ""} {
		file := filepath.Join(root, "emu", name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s := stackAt(root, c)
	action(t, dir, "emu:1", `mkdir -p "$ROOTFS/creds/client" && echo '{"token":"t"}' > "$ROOTFS/creds/creds.json" && chmod 644 "$ROOTFS/creds/creds.json"`)
	action(t, dir, "harness:1", `echo cert > "$FILES/ca.pem"; mkdir -p "$FILES/reports/r-1"; ls "$FILES" > "$FILES/reports/r-1/saw"`)
	action(t, dir, "end-harness:1", `echo whole > "$FILES/reports/r-1/state.json"`)
	return s, c, dir
}

func stackAt(root string, c Container) *Stack {
	return New(Stack{Root: root, Plugin: "plugin-x", Agent: Agent{ClientID: "id", ClientSecret: "agent-secret"}, Settings: Settings{Start: own, User: "501:20", EmulatorImage: "emu:1", HarnessImage: "harness:1", APIImage: "api:1",
		AgentImage: "agent:1", LogLevel: "info", Run: "r-1", DatabasePassword: "db-secret", JWTSecret: "jwt-secret"}}, c)
}

func (s *Stack) must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func started(t *testing.T, s *Stack, c Container) {
	t.Helper()
	ctx := t.Context()
	s.must(t, s.claim(ctx))
	s.must(t, c.up(ctx, s, false, "registry", "emulator"))
	s.must(t, c.Credentials(ctx, containerOf("emulator"), filepath.Join(s.Dir(), "creds")))
	s.must(t, c.up(ctx, s, true, "proxy"))
	s.must(t, c.proxyReady(ctx, s))
	s.must(t, c.up(ctx, s, false, "api"))
}

func text(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Error(err)
	}
	return string(data)
}

// The agent has a clock of its own, so it reaches the API through the relay in its container, and goes by the API of now.
func TestTheRelayOfTheAgent(t *testing.T) {
	s, c, dir := onContainer(t)
	started(t, s, c)
	s.must(t, c.up(t.Context(), s, true, "api")) // it has another address now
	hosts, err := c.hosts(t.Context())
	s.must(t, err)
	_ = calls(t, dir)
	config := filepath.Join(t.TempDir(), "run.yml")
	s.must(t, os.WriteFile(config, nil, 0o600))
	if _, err := s.RunAgent(t.Context(), config, io.Discard); err != nil {
		t.Error(err)
	}
	api, err := s.AgentAPI(t.Context())
	s.must(t, err)
	want := " env wait --relay=" + strings.TrimPrefix(api, "http://") + "=http://" + hosts["api"] + ":8080 /work/emu ./concom agent "
	if all := calls(t, dir); !slices.ContainsFunc(all, func(call string) bool { return strings.Contains(call, want) }) {
		t.Errorf("%q is missing in %q", want, all)
	}
}

// The services come up in the order in which they need each other, with each other's addresses, and nothing of the Mac mounted.
func TestTheStackOnContainer(t *testing.T) {
	s, c, dir := onContainer(t)
	started(t, s, c)
	all := calls(t, dir)
	var order []string
	for _, call := range all {
		if name, ok := strings.CutPrefix(call, "run --detach --progress none --name "+containerOf("")); ok {
			order = append(order, strings.Fields(name)[0])
			if !strings.Contains(call, " --memory ") || !strings.Contains(call, " --label "+StartLabel+"="+own) || !strings.Contains(call, " --network "+Project+" ") {
				t.Errorf("without a limit, a label or its network: %s", call)
			}
		}
		for _, secret := range []string{"db-secret", "jwt-secret", "agent-secret"} {
			if strings.Contains(call, secret) {
				t.Errorf("a secret is in the arguments: %s", call)
			}
		}
		if strings.Contains(call, "volume") || strings.Contains(call, "--mount") {
			t.Errorf("something is mounted: %s", call)
		}
		if strings.Contains(call, "--publish") && strings.Count(call, "--publish ") != strings.Count(call, "--publish 127.0.0.1:") {
			t.Errorf("a port is open to others: %s", call)
		}
	}
	if !slices.Equal(order, []string{"registry", "emulator", "proxy", "postgres", "api"}) {
		t.Errorf("the order is %v", order)
	}
	if n := stateOf(t, dir).Networks; len(n) != 1 || n[0].Configuration["internal"] != true { // all of the containers are in it
		t.Errorf("the network has a way out: %+v", n)
	}
	hosts, err := c.hosts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	proxy := all[slices.IndexFunc(all, func(call string) bool { return strings.Contains(call, "--name "+containerOf("proxy")+" ") })]
	if !strings.Contains(proxy, " --entrypoint /harness ") || !strings.Contains(proxy, " harness:1 env wait /work/emu /harness proxy --contract=/work/emu/contract --upstream=http://"+hosts["emulator"]+":18090 ") || !strings.HasSuffix(proxy, " --own-addresses") {
		t.Errorf("the proxy: %s", proxy)
	}
	if env := text(t, filepath.Join(dir, containerOf("api")+".env")); !strings.Contains(env, "CCF_DB_CONNECTION=host="+hosts["postgres"]+" user=postgres password=db-secret ") {
		t.Errorf("the API: %s", env)
	}
	if left, _ := os.ReadDir(filepath.Join(s.Dir(), privateDir)); len(left) > 0 {
		t.Errorf("the variables are left in %v", left)
	}
	if info, err := os.Stat(filepath.Join(s.Dir(), "creds", "creds.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the credentials: %v, %v", info, err)
	}
	if text(t, filepath.Join(s.Dir(), "ca.pem")) != "cert\n" {
		t.Error("the certificate of the proxy is not here")
	}
	at, err := c.addresses(t.Context(), s)
	if want := (addresses{api: "127.0.0.1:18000", registry: hosts["registry"] + ":5000", proxy: hosts["proxy"] + ":18080"}); err != nil || at != want {
		t.Errorf("the addresses for the agent: %+v, %v", at, err)
	}
	// What runs already stays when it is asked for again.
	if err := c.up(t.Context(), s, false, "api"); err != nil {
		t.Error(err)
	}
	if again := strings.Join(calls(t, dir), "\n"); strings.Contains(again, "run ") || strings.Contains(again, "delete") {
		t.Errorf("it was started again: %s", again)
	}
	// The next proxy has its own files, and the reports of the last one are here.
	s.must(t, c.endProxy(t.Context(), s))
	if got := text(t, filepath.Join(s.Dir(), "reports", "r-1", "state.json")); got != "whole\n" {
		t.Errorf("the reports: %q", got)
	}
	if saw := strings.Fields(text(t, filepath.Join(s.Dir(), "reports", "r-1", "saw"))); !slices.Contains(saw, "contract") || !slices.Contains(saw, "creds") {
		t.Errorf("the proxy had the files %v", saw)
	}
	s.must(t, c.up(t.Context(), s, true, "proxy"))
	if s.must(t, c.remove(t.Context(), s, "api", "postgres")); c.running(t.Context(), s, "api") {
		t.Error("the API still runs")
	}
	if _, err := c.addresses(t.Context(), s); err == nil {
		t.Error("an API that is gone has an address")
	}
}

func TestTheAgentOnContainer(t *testing.T) {
	s, c, dir := onContainer(t)
	started(t, s, c)
	config := filepath.Join(t.TempDir(), "run.yml")
	if err := os.WriteFile(config, []byte("the config"), 0o600); err != nil {
		t.Fatal(err)
	}
	hosts, _ := c.hosts(t.Context())
	for name, tc := range map[string]struct {
		script string
		code   int
		failed string
	}{
		"it works":       {`cat "$FILES/config.yml" "$FILES/ca.pem" "$FILES/creds/creds.json"; echo "$@"`, 0, ""},
		"it fails":       {`echo why >&2; exit 7`, 7, ""},
		"it ends with 1": {`exit 1`, 1, ""},
	} {
		action(t, dir, "agent:1", tc.script)
		var log bytes.Buffer
		_ = calls(t, dir)
		code, err := s.RunAgent(t.Context(), config, &log)
		if err != nil || code != tc.code {
			t.Errorf("%s: %d, %v", name, code, err)
		}
		if name == "it works" && log.String() != "the configcert\n{\"token\":\"t\"}\n./concom agent -c /work/emu/config.yml\n" {
			t.Errorf("the agent saw %q", log.String())
		}
		if name == "it fails" && log.String() != "why\n" {
			t.Errorf("its log is %q", log.String())
		}
		if got := strings.Join(calls(t, dir), "\n"); strings.Contains(got, "agent-secret") {
			t.Errorf("the key of the agent is in the arguments: %s", got)
		}
	}
	for _, thing := range stateOf(t, dir).Containers {
		if strings.Contains(thing.ID, "agent") || strings.Contains(thing.ID, "copy") {
			t.Errorf("%s is left", thing.ID)
		}
	}
	envs, _ := filepath.Glob(filepath.Join(dir, ContainerPrefix+"agent-*.env"))
	if len(envs) == 0 {
		t.Fatal("the agent had no variables")
	}
	env := text(t, envs[0])
	for _, want := range []string{"HTTPS_PROXY=http://" + hosts["proxy"] + ":18081\n", "NO_PROXY=localhost,127.0.0.1," + hosts["api"] + "," + hosts["proxy"] + "," + hosts["registry"] + "\n", "CCF_API_AUTH_CLIENT_SECRET=agent-secret\n", "GCE_METADATA_HOST=" + hosts["proxy"] + ":18081\n"} {
		if !strings.Contains(env, want) {
			t.Errorf("%q is missing in\n%s", want, env)
		}
	}
	// One that does not get its files would wait for ever.
	if err := os.WriteFile(filepath.Join(dir, "no-put"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, err := s.RunAgent(t.Context(), config, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "the files of ") {
		t.Errorf("an agent without its files: %d, %v", code, err)
	}
	// One that the engine cannot start did not end with a code.
	if err := os.WriteFile(filepath.Join(dir, "off"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RunAgent(t.Context(), config, &bytes.Buffer{}); err == nil {
		t.Error("an agent that did not run is no error")
	}
}

// The command that ran the agent ends before the list of container says so.
func TestAnAgentThatTheListStillHasAsRunning(t *testing.T) {
	s, c, dir := onContainer(t)
	started(t, s, c)
	config, late := filepath.Join(t.TempDir(), "run.yml"), filepath.Join(dir, "late")
	if err := os.WriteFile(config, []byte("the config"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{0, 7} {
		action(t, dir, "agent:1", fmt.Sprintf("exit %d", want))
		if err := os.WriteFile(late, []byte("..."), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, err := s.RunAgent(t.Context(), config, &bytes.Buffer{}); err != nil || code != want {
			t.Errorf("an agent that ended with %d: %d, %v", want, code, err)
		}
		if left := text(t, late); left != "" {
			t.Errorf("the list was right too early: %q", left)
		}
	}
	patience := settlePatience
	t.Cleanup(func() { settlePatience = patience })
	settlePatience = 300 * time.Millisecond
	if err := os.WriteFile(late, bytes.Repeat([]byte("."), 1000), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RunAgent(t.Context(), config, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "still runs after 300ms") {
		t.Errorf("one that never ends: %v", err)
	}
}

func TestDownOnContainer(t *testing.T) {
	s, c, dir := onContainer(t)
	started(t, s, c)
	left, err := Down(t.Context(), c, s.Dir(), own)
	if err != nil || left != "" {
		t.Errorf("%q, %v", left, err)
	}
	if state := stateOf(t, dir); len(state.Containers)+len(state.Networks) > 0 {
		t.Errorf("it left %+v", state)
	}
	if got := text(t, filepath.Join(s.Dir(), "reports", "r-1", "state.json")); got != "whole\n" {
		t.Errorf("the reports are lost: %q", got)
	}
	if _, err := Down(t.Context(), c, s.Dir(), own); err != nil {
		t.Errorf("a second time: %v", err)
	}
}

// Of two that start at once the second one sees the claim, and its `down` takes nothing of the first one away.
func TestTwoStacksOnContainer(t *testing.T) {
	first, c, dir := onContainer(t)
	started(t, first, c)
	before := stateOf(t, dir)
	second := New(Stack{Root: t.TempDir(), Settings: Settings{Start: foreign}}, c)
	if err := second.claim(t.Context()); err == nil || !strings.Contains(err.Error(), "is there already, from "+first.Dir()+". Take it away with harness env down --root "+first.Root) {
		t.Errorf("the claim: %v", err)
	}
	if err := os.Mkdir(second.Dir(), 0o755); err != nil { // `up` has made it
		t.Fatal(err)
	}
	left, err := Down(t.Context(), c, second.Dir(), foreign)
	if err != nil || left != first.Dir() {
		t.Errorf("down of the second: %q, %v", left, err)
	}
	after := stateOf(t, dir)
	if len(after.Containers) != len(before.Containers) || len(after.Networks) != 1 {
		t.Errorf("it took something away: %+v", after)
	}
	if err := Taken(t.Context(), c, own); err != nil {
		t.Errorf("the first one is in its own way: %v", err)
	}
}

func TestOpenOnContainer(t *testing.T) {
	first, c, _ := onContainer(t)
	first.must(t, first.save())
	first.must(t, os.WriteFile(filepath.Join(first.Dir(), composeFile), composeYAML, 0o644))
	if _, err := Open(t.Context(), first.Root); err == nil || !strings.Contains(err.Error(), "container has none of its containers any more") {
		t.Errorf("before it is up: %v", err)
	}
	started(t, first, c)
	if _, err := Open(t.Context(), first.Root); err == nil || !strings.Contains(err.Error(), "does not answer") { // nothing listens in a test
		t.Errorf("its own: %v", err)
	}
	second := New(Stack{Root: t.TempDir(), Agent: Agent{ClientSecret: "a"}, Settings: Settings{Start: foreign}}, c)
	first.must(t, os.Mkdir(second.Dir(), 0o755))
	first.must(t, second.save())
	if _, err := Open(t.Context(), second.Root); err == nil || !strings.Contains(err.Error(), "is there already, from "+first.Dir()) {
		t.Errorf("another one: %v", err)
	}
}

// An agent that was left is taken away by the start that it belongs to, whether it still runs or not.
func TestAgentsThatWereLeftOnContainer(t *testing.T) {
	s, c, dir := onContainer(t)
	started(t, s, c)
	for name, start := range map[string]string{agentPrefix + "runs": own, agentPrefix + "ended": own, agentPrefix + "other": foreign, ContainerPrefix + "copy-x": own} {
		_, err := c.Run(t.Context(), "run", "--detach", "--name", name, "--label", StartLabel+"="+start, "registry:2")
		s.must(t, err)
	}
	_, err := c.Run(t.Context(), "stop", agentPrefix+"ended")
	s.must(t, err)
	s.must(t, s.endAgents(t.Context()))
	var left []string
	for _, thing := range stateOf(t, dir).Containers {
		if strings.HasPrefix(thing.ID, ContainerPrefix) && !strings.HasPrefix(thing.ID, containerOf("")) {
			left = append(left, thing.ID)
		}
	}
	slices.Sort(left)
	if want := []string{agentPrefix + "other", ContainerPrefix + "copy-x"}; !slices.Equal(left, want) {
		t.Errorf("left are %v, want %v", left, want)
	}
}

func TestContainerAnswers(t *testing.T) {
	c, dir := fakeContainer(t)
	if _, err := c.Answers(t.Context()); err != nil {
		t.Error(err)
	}
	for version, want := range map[string]string{"container CLI version 1.6.9 (build: release)": "is too old", "container CLI version 2.0.0": "", "something else": "may not be Apple's"} {
		if err := os.WriteFile(filepath.Join(dir, "version"), []byte(version), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Answers(t.Context()); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", version, err)
		}
	}
	_ = os.Remove(filepath.Join(dir, "version"))
	_ = os.WriteFile(filepath.Join(dir, "off"), nil, 0o600)
	if _, err := c.Answers(t.Context()); err == nil || !strings.Contains(err.Error(), "Start it with: container system start") {
		t.Errorf("one that is off: %v", err)
	}
}

func TestChoose(t *testing.T) {
	c, dir := fakeContainer(t)
	bin := strings.Split(os.Getenv("PATH"), ":")[0]
	t.Setenv("PATH", bin) // this machine can have a docker of its own
	docker := func(text string) {
		if err := os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	check := func(what, ask, want, says string) {
		t.Helper()
		e, _, note, err := Choose(t.Context(), ask, c.Environ)
		got := ""
		if err == nil {
			got = e.Name()
		} else {
			note = err.Error()
		}
		if got != want || !strings.Contains(note, says) {
			t.Errorf("%s: %s, %q", what, got, note)
		}
	}
	check("only container", "", ContainerEngine, "docker is not there")
	docker("echo Cannot connect >&2; exit 1")
	check("a docker that is off", "", ContainerEngine, "docker is not there or does not answer")
	check("docker by name", DockerEngine, "", "docker does not answer")
	docker("echo arm64")
	check("both", "", DockerEngine, "uses docker")
	check("container by name", ContainerEngine, ContainerEngine, "as asked for")
	check("another", "podman", "", "the engine is docker or container")
	docker("exit 1")
	_ = os.WriteFile(filepath.Join(dir, "off"), nil, 0o600)
	check("none works", "", "", "neither docker nor container works. Start one of them")
}

func TestPublisherAndEnded(t *testing.T) {
	s, c, _ := onContainer(t)
	started(t, s, c)
	if got := c.Publisher(t.Context(), 18081); got != containerOf("proxy") {
		t.Errorf("18081 is of %q", got)
	}
	if got := c.Publisher(t.Context(), 18082); got != "" {
		t.Errorf("18082 is of %q", got)
	}
	if c.Ended(t.Context(), containerOf("proxy")) || c.Ended(t.Context(), "none") {
		t.Error("one that runs, or that is not there, has ended")
	}
	s.must(t, c.endProxy(t.Context(), s))
	if !c.Ended(t.Context(), containerOf("proxy")) {
		t.Error("the proxy still runs")
	}
}

// Every key of compose.yaml is read, and with the default names it says what compose sees.
func TestServices(t *testing.T) {
	s := New(Stack{Root: "/r", Settings: Settings{Start: own, User: "1:1", EmulatorImage: "e", HarnessImage: "h", APIImage: "a", AgentImage: "g", LogLevel: "debug", Run: "r"}}, Docker{})
	all, err := readServices(s.values())
	if err != nil {
		t.Fatal(err)
	}
	if got := sortedKeys(all); !slices.Equal(got, []string{"agent", "api", "emulator", "postgres", "proxy", "registry"}) {
		t.Errorf("the services are %v", got)
	}
	for name, of := range all {
		if of.Container.Memory == "" {
			t.Errorf("%s has no limit of memory", name)
		}
		for _, v := range of.Volumes {
			if of.Container.Files == "" && of.Container.Out == "" {
				t.Errorf("%s needs %s, and has no other way to it", name, v.Target)
			}
		}
	}
	if all["agent"].Environment["HTTPS_PROXY"] != AgentForward || !slices.Equal(all["emulator"].Command, []string{"--log-level=debug"}) || time.Duration(all["proxy"].Grace) != 2*time.Minute || all["postgres"].Healthcheck.Retries != 60 {
		t.Errorf("%+v", all)
	}
	odd := maps.Clone(s.values())
	odd["HARNESS_E2E_DIR"] = `/a "b" #c: {d}`
	if all, err := readServices(odd); err != nil || all["emulator"].Volumes[0].Source != `/a "b" #c: {d}/creds` {
		t.Errorf("a folder with an odd name: %v, %v", all["emulator"].Volumes, err)
	}
	odd["HARNESS_E2E_API_IMAGE"] = ""
	if _, err := readServices(odd); err == nil || !strings.Contains(err.Error(), "HARNESS_E2E_API_IMAGE has no value") {
		t.Errorf("no value: %v", err)
	}
}

func TestHealthy(t *testing.T) {
	s, c, dir := onContainer(t)
	ctx := t.Context()
	s.must(t, s.claim(ctx))
	s.must(t, c.up(ctx, s, false, "registry"))
	of := serviceSpec{}
	of.Healthcheck = &struct {
		Test              []string
		Interval, Timeout duration
		Retries           int
	}{[]string{"CMD-SHELL", "ready"}, duration(time.Millisecond), duration(5 * time.Second), 3}
	action(t, dir, "exec-registry:2", `echo x >> "$ROOTFS/n"; [ $(wc -l < "$ROOTFS/n") -ge 3 ]`)
	if err := c.healthy(ctx, "registry", of); err != nil {
		t.Errorf("the third time it is: %v", err)
	}
	action(t, dir, "exec-registry:2", `echo no >&2; exit 1`)
	if err := c.healthy(ctx, "registry", of); err == nil || !strings.Contains(err.Error(), "registry is not ready") {
		t.Errorf("never: %v", err)
	}
	s.must(t, c.RemoveContainer(context.WithoutCancel(ctx), containerOf("registry")))
}

// A proxy that crashed left no reports with container, where they were in it only, and unfinished ones or none with docker.
// Either way StopProxy fails with the end of its log, and so nothing is judged by them.
func TestAProxyThatCrashed(t *testing.T) {
	const unfinished = `{"complete": false, "exchanges": 0, "escapes": 0}`
	const whole = `{"complete": true, "exchanges": 0, "escapes": 0}`
	check := func(t *testing.T, s *Stack, want string) {
		t.Helper()
		reports, err := s.StopProxy(t.Context())
		if want == "" {
			if err != nil || reports != filepath.Join(s.ReportsDir(), "r-1") {
				t.Errorf("a proxy that ended well: %q, %v", reports, err)
			}
			return
		}
		if _, ok := errors.AsType[*InfraError](err); !ok || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "the log of") || reports != "" {
			t.Errorf("want %q, got %q, %v", want, reports, err)
		}
	}
	for name, tc := range map[string]struct{ state, want string }{
		"without reports": {"", "the proxy left no reports"}, "with unfinished ones": {unfinished, "were complete"}, "not at all": {whole, ""},
	} {
		t.Run("docker, "+name, func(t *testing.T) {
			s := New(Stack{Root: t.TempDir(), Settings: Settings{Start: own, Run: "r-1"}}, fakeDocker(t, `case "$*" in *logs*) echo the log of proxy;; esac`))
			dir := filepath.Join(s.ReportsDir(), "r-1")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.state != "" {
				if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(tc.state), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			check(t, s, tc.want)
		})
		t.Run("container, "+name, func(t *testing.T) {
			s, c, dir := onContainer(t)
			action(t, dir, "end-harness:1", `[ -z '`+tc.state+`' ] || echo '`+tc.state+`' > "$FILES/reports/r-1/state.json"`)
			started(t, s, c)
			check(t, s, tc.want)
		})
	}
	t.Run("container, its machine is gone", func(t *testing.T) {
		s, c, dir := onContainer(t)
		action(t, dir, "end-harness:1", `echo '`+whole+`' > "$FILES/reports/r-1/state.json"`)
		started(t, s, c)
		if _, err := c.Run(t.Context(), "stop", containerOf("proxy")); err != nil { // nobody took them out
			t.Fatal(err)
		}
		check(t, s, "the proxy left no reports")
	})
}

// A build that does not come to its end does not keep `up` for ever, and says where to look. One that fails says why.
func TestBuild(t *testing.T) {
	c, dir := fakeContainer(t)
	patience := buildPatience
	t.Cleanup(func() { buildPatience = patience })
	buildPatience = 20 * time.Second
	if err := c.Build(t.Context(), "x:1", "arm64", t.TempDir()); err != nil {
		t.Errorf("container: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "no-build"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.Build(t.Context(), "x:1", "arm64", t.TempDir()); err == nil || !strings.Contains(err.Error(), "failed to solve") || !strings.Contains(err.Error(), "#5 [2/2] COPY") {
		t.Errorf("one that fails: %v", err)
	}
	buildPatience = 200 * time.Millisecond
	bin := strings.Split(os.Getenv("PATH"), ":")[0]
	for _, name := range []string{DockerEngine, ContainerEngine} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\nexec sleep 60\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		engine Engine
		want   string
	}{{Docker(c), "docker buildx ls"}, {c, "container builder status"}} {
		err := tc.engine.Build(t.Context(), "x:1", "arm64", t.TempDir())
		if _, ok := errors.AsType[*InfraError](err); !ok || !strings.Contains(err.Error(), "in 200ms") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.engine.Name(), err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := tc.engine.Build(ctx, "x:1", "arm64", t.TempDir()); !errors.Is(err, context.Canceled) {
			t.Errorf("%s that was stopped: %v", tc.engine.Name(), err)
		}
	}
}
