package kit

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const failing = `{ "apiVersion": "harness.ccf.dev/v1alpha1", "kind": "Scenario", "metadata": { "name": "x", "description": "x" }, "extends": "baseline",
	"state": { "organization": [ { "key": "example-org", "merge": { "two_factor_requirement_enabled": false } } ] } }`

func twoFactor(t *testing.T, h http.Handler) any {
	t.Helper()
	return decode(t, send(t, h, "GET /_emu/state?resource=organization", ""))["organization"].(map[string]any)["example-org"].(map[string]any)["two_factor_requirement_enabled"]
}

func TestAdminInfo(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("teams/list", getOrg)
	s.Handle("orgs/get", getOrg)
	info := decode(t, send(t, s.Handler(), "GET /_emu/info", ""))
	handlers, missing := texts(info["handlers"]), texts(info["missing"])
	if info["contract"] != 1.0 || info["plugin"] != "plugin-reference" || info["kit"] == "" || info["scopeSha256"] != contract.Sum([]byte(read(t, "scope.json"))) || info["lockSha256"] != contract.Sum([]byte(read(t, "spec.lock"))) {
		t.Errorf("got %v", info)
	}
	if !slices.Equal(handlers, []string{"Query.node", "apps/create-installation-access-token", "orgs/get", "teams/list"}) || len(missing) != 4 || !slices.Contains(missing, "repos/get-content") {
		t.Errorf("handlers %v, missing %v", handlers, missing)
	}
}

func texts(v any) []string {
	var out []string
	for _, e := range v.([]any) {
		out = append(out, e.(string))
	}
	return out
}

func TestSeedAndReset(t *testing.T) {
	h := newServer(t, map[string]string{"scenarios/other.yaml": scenario("state: { organization: [{ key: example-org, remove: true }] }")}).Handler()
	first := send(t, h, "GET /_emu/state", "").Body.String()
	if w := send(t, h, "POST /_emu/seed", failing); w.Code != 200 || decode(t, w)["applied"].(map[string]any)["organization"] != 1.0 {
		t.Errorf("seed: %d %s", w.Code, w.Body)
	}
	if twoFactor(t, h) != false {
		t.Error("the seed changed nothing")
	}
	yaml := scenario("state: { organization: [{ key: example-org, merge: { public_repos: 4 } }] }")
	if w := send(t, h, "POST /_emu/seed", yaml); w.Code != 200 || twoFactor(t, h) != false {
		t.Errorf("a second seed, as YAML, comes on top of the first: %d %s", w.Code, w.Body)
	}
	if w := send(t, h, "POST /_emu/reset", ""); w.Code != 204 || send(t, h, "GET /_emu/state", "").Body.String() != first {
		t.Errorf("reset does not give the first state again: %d %s", w.Code, w.Body)
	}
	if w := send(t, h, "POST /_emu/reset", `{"scenario": "other"}`); w.Code != 204 || strings.Contains(send(t, h, "GET /_emu/state", "").Body.String(), "example-org") {
		t.Errorf("reset to another scenario: %d %s", w.Code, w.Body)
	}
}

// A number of a scenario comes out of a handler with every digit, whatever the scenario is written in. A float64
// would give two objects with neighbouring ids one id.
func TestASeedKeepsLargeNumbers(t *testing.T) {
	const large = "9007199254740993"
	whole := newServer(t, nil).world.loadedID(t)
	for name, body := range map[string]string{
		"merge in YAML":  scenario("state: { organization: [{ key: example-org, merge: { id: " + large + " } }] }"),
		"merge in JSON":  `{"apiVersion": "harness.ccf.dev/v1alpha1", "kind": "Scenario", "extends": "baseline", "metadata": {"name": "x", "description": "x"}, "state": {"organization": [{"key": "example-org", "merge": {"id": ` + large + `}}]}}`,
		"a whole object": scenario("state: { organization: [{ object: " + strings.Replace(whole, "$ID", large, 1) + " }] }"),
	} {
		s := newServer(t, nil)
		s.Handle("orgs/get", getOrg)
		if w := send(t, s.Handler(), "POST /_emu/seed", body); w.Code != 200 {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
		if w := send(t, s.Handler(), "GET /orgs/example-org", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"id":`+large+",") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

// loadedID is the baseline's example-org as JSON, with $ID in the place of its id.
func (w *world) loadedID(t *testing.T) string {
	t.Helper()
	l, err := w.load(Baseline, wire)
	if err != nil {
		t.Fatal(err)
	}
	org, ok := w.store.begin(l.state).Get("organization", "example-org")
	if !ok {
		t.Fatal("there is no example-org")
	}
	org["id"] = "$ID"
	data, err := json.Marshal(org)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Replace(string(data), `"$ID"`, "$ID", 1)
}

func TestTwoStartsHaveOneState(t *testing.T) {
	a, b := newServer(t, nil), newServer(t, nil)
	if x, y := send(t, a.Handler(), "GET /_emu/state", "").Body.String(), send(t, b.Handler(), "GET /_emu/state", "").Body.String(); x != y || len(x) < 1000 {
		t.Error("two starts differ")
	}
}

func TestAdminClock(t *testing.T) {
	h := newServer(t, nil).Handler()
	for _, tc := range [][2]string{
		{`{"advance": "24h"}`, "2026-01-16T12:00:00Z"},
		{`{"advance": "30m"}`, "2026-01-16T12:30:00Z"},
		{`{"set": "2027-01-01T00:00:00Z"}`, "2027-01-01T00:00:00Z"},
	} {
		if w := send(t, h, "POST /_emu/clock", tc[0]); w.Code != 200 || decode(t, w)["clock"] != tc[1] {
			t.Errorf("%s: %d %s, want %s", tc[0], w.Code, w.Body, tc[1])
		}
	}
	fixed := newServer(t, nil, WithClock(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))).Handler()
	send(t, fixed, "POST /_emu/reset", "")
	if w := send(t, fixed, "POST /_emu/clock", `{"advance": "1h"}`); decode(t, w)["clock"] != "2030-01-01T01:00:00Z" {
		t.Errorf("a clock that was set for all scenarios: %s", w.Body)
	}
	// A seed does not take it back, whether it has a clock or not.
	for _, seed := range []string{scenario("state: {}"), scenario("clock: 2027-01-01T00:00:00Z\nstate: {}")} {
		send(t, fixed, "POST /_emu/seed", seed)
	}
	if w := send(t, fixed, "POST /_emu/clock", `{"advance": "1h"}`); decode(t, w)["clock"] != "2030-01-01T02:00:00Z" {
		t.Errorf("a seed changes the clock: %s", w.Body)
	}
}

func TestAdminRefuses(t *testing.T) {
	h := newServer(t, nil).Handler()
	before := send(t, h, "GET /_emu/state", "").Body.String()
	for _, tc := range []struct {
		line, body string
		headers    []string
		status     int
		problem    string // the text, and the place before it
	}{
		{"POST /_emu/seed", strings.Replace(failing, `": false`, `": "no"`, 1), nil, 422, "state.organization[0].two_factor_requirement_enabled: type"},
		{"POST /_emu/seed", strings.Replace(failing, `"example-org"`, `"none"`, 1), nil, 422, "state.organization[0]: there is no organization none"},
		{"POST /_emu/seed", `{"kind": "Scenario"}`, nil, 422, "apiVersion: is missing"},
		{"POST /_emu/seed", `{"a": b}`, nil, 422, ": not JSON"},
		{"POST /_emu/reset", `{"scenario": "none"}`, nil, 422, "scenario: the emulator has no scenario none"},
		{"POST /_emu/reset", `{"scenario": "../baseline"}`, nil, 422, "scenario: must be lower-case words"},
		{"POST /_emu/clock", `{}`, nil, 422, ": must have advance or set"},
		{"GET /_emu/state?resource=x", "", nil, 422, "resource: there is no resource x"},
		{"GET /_emu/other", "", nil, 404, ": the admin API has no GET at this path"},
		{"GET /_emu/info", "", []string{"Host: evil.example.com"}, 403, ": the admin API answers on this machine only"},
		{"POST /_emu/reset", "", []string{"Origin: https://evil.example"}, 403, ": the admin API answers on this machine only"},
		{"POST /_emu/reset", "", []string{"Origin: null"}, 403, ": the admin API answers on this machine only"},
		{"POST /_emu/reset", "", []string{"Sec-Fetch-Site: cross-site"}, 403, ": the admin API answers on this machine only"},
		{"POST /_emu/seed", strings.Repeat(" ", maxBody+1), nil, 413, ": the body is too large"},
		{"POST /_emu/reset", "", []string{"Host: 10.0.0.1:18090"}, 403, ": the admin API answers on this machine only"},
	} {
		w := send(t, h, tc.line, tc.body, tc.headers...)
		body := decode(t, w)
		at, _ := body["at"].(string)
		if got, _ := body["error"].(string); w.Code != tc.status || !strings.HasPrefix(at+": "+got, tc.problem) {
			t.Errorf("%s %.40s: %d %s, want %d %q", tc.line, tc.body, w.Code, w.Body, tc.status, tc.problem)
		}
	}
	if send(t, h, "GET /_emu/state", "").Body.String() != before {
		t.Error("something that was refused changed the state")
	}
	for _, host := range []string{"localhost:1", "127.0.0.1", "[::1]:18090", "emulator:18090"} {
		if w := send(t, h, "GET /_emu/info", "", "Host: "+host); w.Code != 200 {
			t.Errorf("%s: %d", host, w.Code)
		}
	}
	for _, own := range []string{"Origin: http://localhost:3000", "Sec-Fetch-Site: same-origin"} {
		if w := send(t, h, "GET /_emu/info", "", own); w.Code != 200 {
			t.Errorf("%s: %d", own, w.Code)
		}
	}
}

// Seeds, resets and requests come at the same time. The race detector looks on.
func TestTheAdminAPIBesideRequests(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("orgs/get", getOrg)
	h := s.Handler()
	calls := [][2]string{
		{"GET /orgs/example-org", ""}, {"POST /_emu/seed", failing}, {"POST /_emu/reset", ""}, {"GET /_emu/state", ""},
		{"POST /_emu/clock", `{"advance": "1h"}`}, {"GET /_emu/info", ""}, {"GET /_emu/faults", ""}, {"PUT /_emu/faults", `{"faults": [{"kind": "latency", "op": "*", "delay": "1ms"}]}`},
	}
	var all sync.WaitGroup
	for i := range 40 * len(calls) {
		all.Go(func() {
			call := calls[i%len(calls)]
			if w := send(t, h, call[0], call[1]); w.Code >= 300 {
				t.Errorf("%s: %d %s", call[0], w.Code, w.Body)
			}
		})
	}
	all.Wait()
}
