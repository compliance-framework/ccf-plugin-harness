package proxy

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func TestLoad(t *testing.T) {
	s := start(t)
	s.stub.does(reply(200, "{}"))
	if err := s.Load(t.Context(), nil); err != nil || len(s.stub.bodies) != 1 || !strings.Contains(s.stub.bodies[0], `"baseline"`) {
		t.Fatalf("got %v and %q", err, s.stub.bodies)
	}
	s.stub.bodies, s.stub.requests = nil, nil
	scenario := &contract.Scenario{Metadata: contract.ScenarioMetadata{Name: "one"}, Extends: "baseline", Check: &contract.ScenarioCheck{ID: "secret_check", Outcome: "pass"}}
	if err := s.Load(t.Context(), scenario); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, r := range s.stub.requests {
		paths = append(paths, r.Method+" "+r.URL.Path)
	}
	if !slices.Equal(paths, []string{"POST /_emu/reset", "POST /_emu/seed"}) {
		t.Fatalf("it calls %q", paths)
	}
	// An emulator of an older kit wants a state, and refuses a check with a field that it does not know.
	if body := s.stub.bodies[1]; strings.Contains(body, "secret_check") || !strings.Contains(strings.ReplaceAll(body, " ", ""), `"state":{}`) || !strings.Contains(body, `"one"`) {
		t.Errorf("it sends %s", body)
	}
	if scenario.Check == nil || scenario.State != nil {
		t.Error("it changes the scenario of its caller")
	}
	if len(s.records(t)) != 0 {
		t.Error("it is in the transcript, as if the client had called it")
	}
}

func TestLoadThatIsRefused(t *testing.T) {
	for _, tc := range []struct{ path, body, want string }{
		{"/_emu/reset", `{"error": "no such scenario"}`, "the emulator refuses it: no such scenario"},
		{"/_emu/seed", `{"error": "is no state", "at": "state.thing"}`, "the emulator refuses it: state.thing: is no state"},
		{"/_emu/seed", `<html>`, "/_emu/seed answers with the status 400"},
	} {
		s := start(t)
		s.stub.does(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == tc.path {
				reply(400, tc.body)(w, r)
				return
			}
			reply(200, "{}")(w, r)
		})
		if err := s.Load(t.Context(), &contract.Scenario{}); err == nil || err.Error() != tc.want {
			t.Errorf("%s: got %v, want %q", tc.path, err, tc.want)
		}
	}
}
