package main

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// A fault that no call met tested nothing, and a wrong value in where looks just so. The run says it, and passes.
func TestFaultsThatNeverHit(t *testing.T) {
	t.Parallel()
	const note = "harness: note: a fault that never hit: "
	for name, tc := range map[string]struct {
		faults string
		calls  int
		notes  []string
	}{
		"none is planted":         {``, 1, nil},
		"it hits":                 {`{"kind": "status", "op": "getThing", "where": {"id": "a"}, "status": 404}`, 1, nil},
		"a value that is wrong":   {`{"kind": "status", "op": "getThing", "where": {"id": "aa"}, "status": 404}`, 1, []string{"status 404 for getThing, where id is aa"}},
		"one that comes later":    {`{"kind": "status", "op": "getThing", "after": 2, "status": 404}`, 2, []string{"status 404 for getThing, after 2 calls"}},
		"one that was reached":    {`{"kind": "status", "op": "getThing", "after": 1, "status": 404}`, 2, nil},
		"one of two, and no call": {`{"kind": "latency", "op": "*", "delay": "1ms"}, {"kind": "status", "op": "getThing", "where": {"id": "a"}, "status": 404}`, 0, []string{"latency for *", "status 404 for getThing, where id is a"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, level := range []string{"info", "warn", "debug"} {
				_, flags := served(t, thing(contract.AuthBearer))
				plantAt(t, flags[3], tc.faults)
				call := strings.Repeat(`"$0" "$@" >/dev/null || true; `, tc.calls)
				got := harnessRun(t, append(flags, "--log-level", level), append([]string{"sh", "-c", call + "true"}, client(t, "get", "${EMU_URL}things/a", "$EMU_TOKEN")...)...)
				_, _, again := harness("report", "gate", "--out", got.out)
				for who, said := range map[string]string{"the run": got.stderr, "the gate": again} {
					var notes []string
					for line := range strings.Lines(said) {
						if text, is := strings.CutPrefix(strings.TrimSpace(line), note); is {
							notes = append(notes, text)
						}
					}
					if strings.Join(notes, "\n") != strings.Join(tc.notes, "\n") {
						t.Errorf("%s, at %s: got %q, want %q, in %s", who, level, notes, tc.notes, said)
					}
				}
				if run := readRun(t, got); got.code != 0 || run.Gate != "passed" {
					t.Errorf("at %s: exit code %d with %+v and %s", level, got.code, run, got.stderr)
				}
			}
		})
	}
}

func plantAt(t *testing.T, address, faults string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, address+contract.FaultsPath, strings.NewReader(`{"faults": [`+faults+`]}`))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Transport{}).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("%s: status %d", faults, resp.StatusCode)
	}
}

// An emulator that cannot say it changes nothing: one of an older kit, one that has ended, and one that does not answer.
func TestAnEmulatorThatDoesNotTellOfItsFaults(t *testing.T) {
	t.Parallel()
	for name, answer := range map[string]http.HandlerFunc{
		"an older one": func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "{}", http.StatusNotFound) },
		"another form": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"faults": [{"kind": "secret-of-the-emulator"}]}`))
		},
		"one that has ended":       func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		"one that does not answer": func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, flags := served(t, thing(contract.AuthBearer))
			plantAt(t, flags[3], `{"kind": "status", "op": "getThing", "where": {"id": "aa"}, "status": 404}`)
			upstream, err := url.Parse(flags[3])
			if err != nil {
				t.Fatal(err)
			}
			behind := httputil.NewSingleHostReverseProxy(upstream)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == contract.FaultsPath {
					answer(w, r)
					return
				}
				behind.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)
			flags[3] = server.URL
			for _, level := range []string{"info", "debug"} {
				start := time.Now()
				got := harnessRun(t, append(flags, "--log-level", level), client(t, "get", "${EMU_URL}things/a", "$EMU_TOKEN")...)
				if got.code != 0 || time.Since(start) > 30*time.Second || strings.Contains(got.stderr, "never hit") || strings.Contains(got.stderr, "secret-of-the-emulator") ||
					strings.Count(got.stderr, "harness: the emulator does not say which of its faults hit") != map[string]int{"info": 0, "debug": 1}[level] {
					t.Errorf("at %s: exit code %d after %v with %s", level, got.code, time.Since(start), got.stderr)
				}
				if name == "an older one" && level == "debug" && !strings.Contains(got.stderr, "/_emu/faults answers with the status 404") {
					t.Errorf("it does not say why: %s", got.stderr)
				}
				if data, err := os.ReadFile(filepath.Join(got.out, contract.CoverageFile)); err != nil || strings.Contains(string(data), "neverHit") {
					t.Errorf("at %s: %v, %s", level, err, data)
				}
			}
		})
	}
}
