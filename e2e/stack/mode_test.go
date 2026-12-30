package stack

import (
	"bytes"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
)

// flagOf gives the value of a flag in a command.
func flagOf(command []string, name string) string {
	for _, word := range command {
		if value, ok := strings.CutPrefix(word, "--"+name+"="); ok {
			return value
		}
	}
	return ""
}

// Each run says its mode, and it is that of the proxy which starts for it and of no other.
func TestTheModeOfAProxy(t *testing.T) {
	// The proxy fails at once here, so that nobody waits for its fixed port.
	t.Run(ContainerEngine, func(t *testing.T) {
		s, c, dir := onContainer(t)
		started(t, s, c)
		action(t, dir, "harness:1", "exit 1")
		for i, mode := range []string{proxy.ModeForward, proxy.ModeEndpoint} {
			_ = calls(t, dir)
			if err := s.StartProxy(t.Context(), "m-"+string(rune('a'+i)), mode); err == nil {
				t.Fatal("a proxy that fails is no error")
			}
			all := calls(t, dir)
			at := slices.IndexFunc(all, func(call string) bool { return strings.Contains(call, "--name "+containerOf("proxy")+" ") })
			if at < 0 || !strings.Contains(all[at], " --mode="+mode+" ") {
				t.Errorf("%s: %q", mode, all)
			}
		}
	})
	t.Run(DockerEngine, func(t *testing.T) {
		log := filepath.Join(t.TempDir(), "log")
		s := New(Stack{Root: t.TempDir(), Settings: Settings{Start: own}}, fakeDocker(t, `case "$*" in *" up "*) env | grep ^HARNESS_E2E_MODE >> `+log+`; exit 1;; esac`))
		if err := os.MkdirAll(s.Dir(), 0o755); err != nil {
			t.Fatal(err)
		}
		for i, mode := range []string{proxy.ModeForward, proxy.ModeEndpoint} {
			if err := s.StartProxy(t.Context(), "m-"+string(rune('a'+i)), mode); err == nil {
				t.Fatal("a proxy that fails is no error")
			}
		}
		if got := text(t, log); got != "HARNESS_E2E_MODE=forward\nHARNESS_E2E_MODE=endpoint\n" {
			t.Errorf("compose got %q", got)
		}
	})
}

// The agent finds the API, the registry and the endpoint past the proxy, whatever the mode is. All else goes to the second
// listener, whose certificates come from the authority in the file that the agent trusts.
func TestTheWaysOfAnAgent(t *testing.T) {
	check := func(t *testing.T, s *Stack, all map[string]serviceSpec) {
		t.Helper()
		command, set := all["proxy"].Command, all["agent"].Environment
		if got := flagOf(command, "mode"); got != proxy.ModeForward {
			t.Errorf("the proxy has the mode %q", got)
		}
		if ca := flagOf(command, "ca-out"); ca == "" || ca != set["SSL_CERT_FILE"] {
			t.Errorf("the proxy writes %s, and the agent trusts %s", ca, set["SSL_CERT_FILE"])
		}
		way, err := url.Parse(set["HTTPS_PROXY"])
		if _, port, _ := net.SplitHostPort(flagOf(command, "forward")); err != nil || way.Port() != port {
			t.Errorf("the agent goes to %s, %v", way, err)
		}
		api, err := s.AgentAPI(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		registry, err := s.AgentRegistry(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		at, err := s.engine.addresses(t.Context(), s)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"NO_PROXY", "no_proxy"} {
			direct := strings.Split(set[name], ",")
			for _, address := range []string{strings.TrimPrefix(api, "http://"), registry, at.proxy} {
				if host, _, err := net.SplitHostPort(address); err != nil || !slices.Contains(direct, host) {
					t.Errorf("%s is %v, without %s", name, direct, address)
				}
			}
		}
	}
	t.Run(ContainerEngine, func(t *testing.T) {
		s, c, dir := onContainer(t)
		s.Settings.Mode = proxy.ModeForward
		started(t, s, c)
		all, err := c.services(t.Context(), s, nil)
		if err != nil {
			t.Fatal(err)
		}
		check(t, s, all)
		// Each proxy has an authority of its own, and the agent gets that of the one that runs.
		action(t, dir, "harness:1", `echo the second > "$FILES/ca.pem"`)
		s.must(t, c.up(t.Context(), s, true, "proxy"))
		s.must(t, c.proxyReady(t.Context(), s))
		action(t, dir, "agent:1", `cat "$FILES/ca.pem"`)
		config := filepath.Join(t.TempDir(), "run.yml")
		s.must(t, os.WriteFile(config, nil, 0o600))
		var log bytes.Buffer
		if _, err := s.RunAgent(t.Context(), config, &log); err != nil || log.String() != "the second\n" {
			t.Errorf("the agent trusts %q, %v", log.String(), err)
		}
	})
	t.Run(DockerEngine, func(t *testing.T) {
		s := stackAt("/r", Container{})
		s.engine, s.Settings.Mode = Docker{}, proxy.ModeForward
		all, err := readServices(s.values())
		if err != nil {
			t.Fatal(err)
		}
		check(t, s, all)
		mounts := all["agent"].Volumes
		if !slices.ContainsFunc(mounts, func(v struct {
			Type, Source, Target string
			ReadOnly             bool `yaml:"read_only"`
		}) bool {
			return v.Source == "/r/emu/ca.pem" && v.Target == AgentCA
		}) {
			t.Errorf("the certificates are not among %v", mounts)
		}
	})
}

// The names for a plugin go by the mode of its run, and not by that of the proxy which stands there now.
func TestTheNamesForAMode(t *testing.T) {
	s := New(Stack{Root: t.TempDir()}, Docker{})
	if err := errors.Join(os.CopyFS(s.ContractDir(), refgrpc.Contract), os.MkdirAll(filepath.Dir(s.CredsFile()), 0o700)); err != nil {
		t.Fatal(err)
	}
	emulator, err := kit.New(refgrpc.Contract, kit.WithCredsFile(s.CredsFile()))
	if err != nil {
		t.Fatal(err)
	}
	_ = emulator.Handler() // it writes the file
	for mode, want := range map[string]string{proxy.ModeEndpoint: AgentEndpoint + "/token", proxy.ModeForward: "https://auth.depot.example.com/token"} {
		set, err := s.AgentVariables(mode)
		if err != nil || set["EMU_URL"] != AgentEndpoint+"/" {
			t.Errorf("%s: EMU_URL is %s, %v", mode, set["EMU_URL"], err)
		}
		if file := text(t, filepath.Join(filepath.Dir(s.CredsFile()), "agent", "service-account.json")); !strings.Contains(file, `"`+want+`"`) {
			t.Errorf("%s: the credentials file does not lead to %s", mode, want)
		}
	}
}
