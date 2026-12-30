package stack

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const own, foreign = "0123456789ab", "ffffffffffff"

// project is a docker that has the containers c1 and c2, two networks and one volume of a start, and another owner beside it.
func project(t *testing.T, others string) (Docker, func() string) {
	log := filepath.Join(t.TempDir(), "log")
	d := fakeDocker(t, `echo "$*" >> `+log+`
case "$*" in
*"label=ccf-harness.start=`+own+`"*) case "$1" in ps) echo c1; echo c2 ;; network) echo n1; echo n2 ;; volume) echo v1 ;; esac ;;
"ps "*) printf '`+others+`' ;;
esac`)
	return d, func() string {
		data, _ := os.ReadFile(log)
		_ = os.Remove(log)
		return string(data)
	}
}

// Down removes what has the id of its start, and never what is there beside it.
func TestDown(t *testing.T) {
	dir := t.TempDir()
	for name, tc := range map[string]struct{ others, left, refused string }{
		"alone":                             {own + "|" + dir + `\n`, "", ""},
		"beside another stack":              {foreign + `|/other/emu\n`, "/other/emu", ""},
		"beside one with no id":             {`|/other/emu\n`, "/other/emu", ""},
		"no id, from this folder":           {"|" + dir + `\n`, "", "is from this folder"},
		"another start's, from this folder": {foreign + "|" + dir + `\n`, "", "is from this folder"},
	} {
		d, did := project(t, tc.others)
		if err := os.WriteFile(filepath.Join(dir, stackFile), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		left, err := Down(t.Context(), d, dir, own)
		log := did()
		_, kept := os.Stat(filepath.Join(dir, stackFile))
		if tc.refused != "" {
			if _, ok := errors.AsType[*InfraError](err); !ok || !strings.Contains(err.Error(), tc.refused) || kept != nil || strings.Contains(log, "\nrm ") || strings.Contains(log, "\nstop ") {
				t.Errorf("%s: %v\n%s", name, err, log)
			}
			continue
		}
		if err != nil || left != tc.left || kept == nil {
			t.Errorf("%s: %q, %v", name, left, err)
		}
		if !strings.Contains(log, "\nstop c1 c2\nrm --force --volumes c1 c2\n") || !strings.Contains(log, "\nnetwork rm n1 n2\n") || !strings.Contains(log, "\nvolume rm v1\n") || strings.Contains(log, "compose --") {
			t.Errorf("%s: it did\n%s", name, log)
		}
	}
}

// Of two that start at once, the second one sees the claim of the first one, and starts nothing.
func TestStartBesideAnother(t *testing.T) {
	log := filepath.Join(t.TempDir(), "log")
	d := fakeDocker(t, `echo "$*" >> `+log+`; [ "$1 $2" = "volume ls" ] && echo "`+foreign+`|/other/emu"; exit 0`)
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "emu"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := New(Stack{Root: root, Settings: Settings{Start: own}}, d).Start(t.Context(), "r")
	data, _ := os.ReadFile(log)
	if _, ok := errors.AsType[*InfraError](err); !ok || !strings.Contains(err.Error(), "is there already, from /other/emu. Take it away with harness env down --root /other") || strings.Contains(string(data), "compose --") {
		t.Errorf("%v\n%s", err, data)
	}
}

// A network of that name can be open, so one that this start did not make is in the way, and it stays.
func TestTheNetworkOfSomebodyElse(t *testing.T) {
	t.Run(ContainerEngine, func(t *testing.T) {
		s, c, dir := onContainer(t)
		if _, err := c.Run(t.Context(), "network", "create", Project); err != nil {
			t.Fatal(err)
		}
		const want = "is there already, and nothing says from which folder"
		for name, err := range map[string]error{"before a start": Taken(t.Context(), c, ""), "the claim": s.claim(t.Context()), "the claim alone": c.claim(t.Context(), own, s.Dir())} {
			if _, ok := errors.AsType[*InfraError](err); !ok || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "container network delete "+Project) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if left, err := Down(t.Context(), c, s.Dir(), own); err != nil || left == "" || len(stateOf(t, dir).Networks) != 1 {
			t.Errorf("down: %q, %v, %+v", left, err, stateOf(t, dir).Networks)
		}
	})
	t.Run(DockerEngine, func(t *testing.T) {
		for of, taken := range map[string]bool{"": true, foreign: true, own: false} {
			log := filepath.Join(t.TempDir(), "log")
			d := fakeDocker(t, `echo "$*" >> `+log+`; case "$1 $2" in "network ls") echo "bridge|"; echo "`+closedNetwork+`|`+of+`" ;; esac`)
			err := d.claim(t.Context(), own, "/r/emu")
			if _, ok := errors.AsType[*InfraError](err); ok != taken || (err != nil) != taken || taken && !strings.Contains(err.Error(), "the network "+closedNetwork+" is there already") {
				t.Errorf("of %q: %v", of, err)
			}
			if strings.Contains(text(t, log), " rm ") {
				t.Errorf("of %q: it was removed", of)
			}
		}
	})
	if _, closed := readNetworks(t); !closed[strings.TrimPrefix(closedNetwork, Project+"_")] {
		t.Errorf("%s is not the closed one of compose.yaml", closedNetwork)
	}
}

func TestTaken(t *testing.T) {
	for name, tc := range map[string]struct {
		list, start string
		taken       bool
	}{
		"nothing":                  {"", "", false},
		"its own":                  {own + `|/r/emu\n`, own, false},
		"another one":              {own + `|/r/emu\n` + foreign + `|/x/emu\n`, own, true},
		"one without a label":      {`|/x/emu\n`, own, true},
		"the same, before a start": {`|/x/emu\n`, "", true},
	} {
		d, _ := project(t, tc.list)
		if err := Taken(t.Context(), d, tc.start); (err != nil) != tc.taken {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// opened writes the files of a start that came to its end, and opens it.
func opened(t *testing.T, e Engine, compose string) error {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "emu"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := New(Stack{Root: root, Agent: Agent{ClientSecret: "a"}, Settings: Settings{Start: own}}, e).save(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "emu", composeFile), []byte(compose), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Open(t.Context(), root)
	return err
}

// The agent of an older harness has a way out, and its proxy knows no mode. So its stack goes down before a run.
func TestOpenOfAnOlderStack(t *testing.T) {
	d, _ := project(t, own+`|/r/emu\n`)
	err := opened(t, d, "name: "+Project+"\n")
	if e, ok := errors.AsType[*NotUpError](err); !ok || !strings.Contains(e.Error(), "another version of the harness started it") || !strings.Contains(e.Error(), "Run harness env down --root ") {
		t.Errorf("got %v", err)
	}
}

// A stack.json that is left from an earlier stack does not open the one that is up now from another root.
func TestOpenOfAnotherStack(t *testing.T) {
	for name, tc := range map[string]struct {
		list, want string
		notUp      bool
	}{
		"another one is up":     {foreign + `|/other/emu\n`, "is there already, from /other/emu. Take it away with harness env down --root /other", false},
		"one without a label":   {`|/other/emu\n`, "is there already, from /other/emu", false},
		"it is not there":       {"", "docker has none of its containers any more", true},
		"it is, and is no help": {own + `|/r/emu\n`, "does not answer", true}, // nothing listens in a test
	} {
		d, _ := project(t, tc.list)
		err := opened(t, d, string(composeYAML))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if _, ok := errors.AsType[*NotUpError](err); ok != tc.notUp {
			t.Errorf("%s: %T", name, err)
		}
	}
	if err := opened(t, fakeDocker(t, "echo it is off >&2; exit 1"), string(composeYAML)); err == nil || !strings.Contains(err.Error(), "it is off") {
		t.Errorf("an engine that is off: %v", err)
	}
}

// The agent of a run that was killed goes before the next one has a new database, and nobody else's does.
func TestAgentsThatWereLeft(t *testing.T) {
	log := filepath.Join(t.TempDir(), "log")
	d := fakeDocker(t, `echo "$*" >> `+log+`
case "$*" in "ps "*"label=ccf-harness.start=`+own+`"*"name=ccf-harness-agent-"*) echo ccf-harness-agent-a; echo ccf-harness-agent-b ;; esac
case "$1" in compose) echo no more >&2; exit 1 ;; esac`)
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "emu"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := New(Stack{Root: root, Settings: Settings{Start: own}}, d)
	if err := s.Fresh(t.Context()); err == nil || !strings.Contains(err.Error(), "no more") {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(log)
	if a, b, api := strings.Index(string(data), "rm --force --volumes ccf-harness-agent-a\n"), strings.Index(string(data), "rm --force --volumes ccf-harness-agent-b\n"), strings.Index(string(data), "compose "); a < 0 || b < a || api < b {
		t.Errorf("it did\n%s", data)
	}
	s.engine = fakeDocker(t, "echo it is off >&2; exit 1")
	if err := s.Fresh(t.Context()); err == nil || !strings.Contains(err.Error(), "docker ps") {
		t.Errorf("an engine that is off: %v", err)
	}
}

// A machine that hangs does not hold `down`, and the stack goes away without its reports.
func TestDownOfAProxyThatHangs(t *testing.T) {
	s, c, dir := onContainer(t)
	started(t, s, c)
	was := takePatience
	takePatience = 200 * time.Millisecond
	t.Cleanup(func() { takePatience = was })
	action(t, dir, "end-harness:1", "exec sleep 5")
	begin := time.Now()
	_, err := Down(t.Context(), c, s.Dir(), own)
	if err == nil || !strings.Contains(err.Error(), "the reports of the proxy") || !strings.Contains(err.Error(), "container exec did not give them in 200ms") {
		t.Errorf("got %v", err)
	}
	if took := time.Since(begin); took > 20*time.Second {
		t.Errorf("it took %v", took)
	}
	if state := stateOf(t, dir); len(state.Containers)+len(state.Networks) > 0 {
		t.Errorf("it left %+v", state)
	}
}

// Whoever finds a stack from a folder that is gone gets the way that works then, with everything the stack has.
func TestTheRootIsGone(t *testing.T) {
	for _, tc := range []struct {
		engine Engine
		want   []string
	}{
		{Docker{}, []string{"docker compose --project-name " + Project + " down --volumes", "docker volume rm " + claimVolume}},
		{Container{}, []string{Project, "or " + agentPrefix + ",", "container delete --force", "container network delete " + Project}},
	} {
		err := taken(tc.engine, []owner{{start: foreign, dir: "/gone/emu"}}, "")
		for _, part := range append(tc.want, "harness env down --root /gone") {
			if err == nil || !strings.Contains(err.Error(), part) {
				t.Errorf("%s: %q is missing in %v", tc.engine.Name(), part, err)
			}
		}
	}
}
