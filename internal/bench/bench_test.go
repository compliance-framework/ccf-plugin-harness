package bench

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"testing/fstest"

	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

func TestMain(m *testing.M) { offline.Main(m) }

func judge(t *testing.T, dir string) *report.Result {
	t.Helper()
	gate, err := report.NewGate("bar", "none")
	if err != nil {
		t.Fatal(err)
	}
	r, err := gate.Judge(dir)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestBench(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	b, err := Start(t.Context(), Options{Contract: refemu.Contract, Register: handlers.Register, Reports: dir})
	if err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]int{b.Proxy.URL() + "/orgs/example-org": 200, "http://api.github.com/orgs/example-org": 403} {
		req, err := http.NewRequest(http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+b.Creds.Token)
		resp, err := b.Network.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s answers %d, want %d", address, resp.StatusCode, want)
		}
	}
	var state map[string]map[string]any
	if err := b.Admin(t.Context(), http.MethodGet, "/_emu/state", nil, &state); err != nil || len(state["team"]) != 3 || !isNumber(state) {
		t.Errorf("the state is %v, %v", state, err)
	}
	if err := b.Admin(t.Context(), http.MethodPost, "/_emu/reset", []byte(`{"scenario": "none"}`), nil); err == nil {
		t.Error("a scenario that does not exist is loaded")
	}
	if err := b.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(b.Creds.KeyFile); err == nil {
		t.Error("the credentials are still there")
	}
	if got := judge(t, dir); len(got.Reasons) != 1 || len(got.NotJudged) != 0 {
		t.Errorf("got %+v, want the escape", got)
	}
}

func TestABenchThatDoesNotStart(t *testing.T) {
	scope, err := fs.ReadFile(refemu.Contract, "scope.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "out")
	for name, o := range map[string]Options{
		"no contract":            {Contract: fstest.MapFS{"scope.json": {Data: scope}}, Register: handlers.Register, Reports: dir},
		"reports that are there": {Contract: refemu.Contract, Register: handlers.Register, Reports: "/dev/null/x"},
	} {
		if b, err := Start(t.Context(), o); err == nil {
			_ = b.Stop()
			t.Errorf("%s: it starts", name)
		}
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("there are reports")
	}
}

// A Register that does not come back leaves no credentials.
func TestAStartThatNeverReturns(t *testing.T) {
	for name, register := range map[string]func(*kit.Server){
		"an operation that nobody has": func(s *kit.Server) { s.Handle("nobody", nil) },
		"the end of the test":          func(*kit.Server) { runtime.Goexit() },
	} {
		temp := t.TempDir()
		t.Setenv("TMPDIR", temp)
		done, wrote := make(chan struct{}), false
		go func() {
			defer close(done)
			defer func() { _ = recover() }()
			_, _ = Start(t.Context(), Options{Contract: refemu.Contract, Reports: filepath.Join(t.TempDir(), "out"), Register: func(s *kit.Server) {
				had, err := filepath.Glob(filepath.Join(temp, "harness-bench-*", "creds.json"))
				wrote = err == nil && len(had) == 1
				register(s)
			}})
			t.Errorf("%s: it returns", name)
		}()
		<-done
		if left, err := filepath.Glob(filepath.Join(temp, "harness-bench-*")); err != nil || len(left) > 0 || !wrote {
			t.Errorf("%s: %q is left, %v; there were credentials: %v", name, left, err, wrote)
		}
	}
}

// isNumber tells whether a number keeps all of its digits.
func isNumber(state map[string]map[string]any) bool {
	team, _ := state["team"]["example-org/team-1"].(map[string]any)
	_, ok := team["id"].(json.Number)
	return ok
}

// What net/http says of an exchange can repeat a part of it. It must not come to the log of the process.
func TestNothingInTheStandardLog(t *testing.T) {
	var said bytes.Buffer
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	b, err := Start(t.Context(), Options{Contract: refemu.Contract, Reports: filepath.Join(t.TempDir(), "out"), Register: func(s *kit.Server) {
		s.Handle("orgs/get", func(*kit.Request) (*kit.Response, error) {
			return &kit.Response{Status: http.StatusOK, Header: http.Header{"Content-Length": {"hahaha"}}, Body: map[string]any{}}, nil
		})
	}})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, b.Proxy.URL()+"/orgs/example-org", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+b.Creds.Token)
	if resp, err := b.Network.RoundTrip(req); err == nil {
		_ = resp.Body.Close()
	}
	if err := b.Stop(); err != nil {
		t.Fatal(err)
	}
	if said.Len() > 0 {
		t.Errorf("it says %s", &said)
	}
}
