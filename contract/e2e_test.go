package contract

import (
	"maps"
	"strings"
	"testing"
)

func TestExpandFillsInTheNamesOfTheEmulator(t *testing.T) {
	values := map[string]string{"EMU_URL": "http://127.0.0.1:1/", "EMU_TOKEN": "a ${EMU_URL} token", "EMU_USER": ""}
	lookup := func(name string) (string, bool) { v, ok := values[name]; return v, ok }
	run := PluginRun{Name: "token", Config: map[string]string{"base_url": "${EMU_URL}api", "token": "${EMU_TOKEN}", "user": "<${EMU_USER}>", "price": "$5"}}
	got, err := run.Expand(lookup)
	if err != nil {
		t.Fatal(err)
	}
	// What stands in a value is not filled in again.
	if want := map[string]string{"base_url": "http://127.0.0.1:1/api", "token": "a ${EMU_URL} token", "user": "<>", "price": "$5"}; !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	run.Config["key"] = "${EMU_APP_KEY_FILE}"
	if _, err := run.Expand(lookup); err == nil || !strings.Contains(err.Error(), "run token: config.key names EMU_APP_KEY_FILE") {
		t.Errorf("a name without a value gives %v", err)
	}
}

func TestEveryCheckIsDecidedByARun(t *testing.T) {
	for name, tc := range map[string]struct{ runs, want string }{
		"one for all rounds":          {"{ name: a, config: {} }", ""},
		"no run for all rounds":       {"{ name: a, rounds: first, config: {} }", "runs: one of them has to be for all rounds"},
		"decided by another":          {"{ name: a, config: {} }, { name: b, config: {}, without: [some_check] }", ""},
		"decided in one round only":   {"{ name: a, rounds: first, config: {} }, { name: b, config: {}, without: [some_check] }", "runs[1].without[0]: no run with rounds: all decides some_check"},
		"decided by none":             {"{ name: a, config: {}, without: [some_check] }", "runs[0].without[0]: no run with rounds: all decides some_check"},
		"each decides what one lacks": {"{ name: a, config: {}, without: [some_check] }, { name: b, config: {}, without: [other_check] }", ""},
	} {
		_, err := ParsePluginE2E("plugin.yaml", []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: PluginE2E\nruns: ["+tc.runs+"]\n"))
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
}
