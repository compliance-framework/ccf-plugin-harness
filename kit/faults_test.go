package kit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func plant(t *testing.T, h http.Handler, list string) {
	t.Helper()
	if w := send(t, h, "PUT /_emu/faults", `{"faults": [`+list+`]}`); w.Code != 204 {
		t.Fatalf("%s: %d %s", list, w.Code, w.Body)
	}
}

func TestFaults(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("orgs/get", getOrg)
	s.Handle("teams/list", func(r *Request) (*Response, error) { return Page(r, r.Store.List("team", r.Path["org"])) })
	h := s.Handler()
	const org, teams = "GET /orgs/example-org", "GET /orgs/example-org/teams"
	reset := strconv.FormatInt(wire.Add(2*time.Second).Unix(), 10)
	for _, tc := range []struct {
		faults string
		calls  []string // a call and its status
		header string   // of the first call
	}{
		{`{"kind": "status", "op": "orgs/get", "times": 1, "status": 401}`, []string{org + " 401", org + " 200"}, "X-Emulator-Fault: status"},
		{`{"kind": "server-error", "op": "orgs/get", "times": 2, "status": 502}`, []string{org + " 502", teams + " 200", org + " 502", org + " 200"}, "X-Emulator-Fault: server-error"},
		{`{"kind": "server-error", "op": "*", "status": 503}`, []string{org + " 503", teams + " 503", org + " 503"}, "X-Emulator-Fault: server-error"},
		{`{"kind": "server-error", "op": "*", "after": 1, "times": 1, "status": 503}`, []string{org + " 200", teams + " 503", org + " 200"}, "X-Emulator-Fault: "},
		{`{"kind": "rate-limit", "op": "*", "times": 1, "resetIn": "2s"}`, []string{org + " 403", org + " 200"}, "X-RateLimit-Remaining: 0"},
		{`{"kind": "rate-limit", "op": "*", "times": 1, "resetIn": "2s"}`, []string{org + " 403"}, "X-RateLimit-Reset: " + reset},
		{`{"kind": "secondary-rate-limit", "op": "teams/list", "times": 1, "retryAfter": "1500ms"}`, []string{teams + " 403", teams + " 200"}, "Retry-After: 2"},
		{`{"kind": "status", "op": "teams/list", "times": 1, "status": 403}, {"kind": "status", "op": "teams/list", "times": 1, "status": 404}`, []string{teams + " 403", teams + " 404", teams + " 200"}, "X-Emulator-Fault: status"},
		{``, []string{org + " 200"}, "X-RateLimit-Limit: 5000"},
		// Every call counts for every fault, whichever answers it and wherever it stands in the list.
		{`{"kind": "server-error", "op": "orgs/get", "times": 2, "status": 503}, {"kind": "status", "op": "orgs/get", "after": 2, "times": 1, "status": 404}`, []string{org + " 503", org + " 503", org + " 404", org + " 200"}, "X-Emulator-Fault: server-error"},
		{`{"kind": "status", "op": "orgs/get", "times": 1, "status": 401}, {"kind": "status", "op": "orgs/get", "after": 1, "times": 1, "status": 404}`, []string{org + " 401", org + " 404", org + " 200"}, "X-Emulator-Fault: status"},
		{`{"kind": "status", "op": "orgs/get", "after": 1, "times": 1, "status": 404}, {"kind": "status", "op": "orgs/get", "times": 1, "status": 401}`, []string{org + " 401", org + " 404", org + " 200"}, "X-Emulator-Fault: status"},
		{`{"kind": "server-error", "op": "*", "status": 503}`, []string{"GET /orgs/example-org/hooks 501", "GET /orgs/example-org/sso 404"}, "X-Emulator-Fault: "}, // only what is scoped
	} {
		plant(t, h, tc.faults)
		for i, call := range tc.calls {
			at := strings.LastIndex(call, " ")
			w := send(t, h, call[:at], "")
			name, value, _ := strings.Cut(tc.header, ": ")
			if strconv.Itoa(w.Code) != call[at+1:] || i == 0 && w.Header().Get(name) != value {
				t.Errorf("%s, call %d: %d with %v, want %s with %q", tc.faults, i+1, w.Code, w.Header(), call, tc.header)
			}
			if w.Code >= 400 && decode(t, w)["message"] == "" {
				t.Errorf("%s: %s is no error of the vendor", tc.faults, w.Body)
			}
		}
	}
	plant(t, h, `{"kind": "secondary-rate-limit", "op": "*", "times": 1, "retryAfter": "1s"}`)
	if docs := decode(t, send(t, h, org, ""))["documentation_url"]; docs != "https://docs.github.com/rest/orgs/orgs#secondary-rate-limits" {
		t.Errorf("the page of a secondary limit is %v", docs)
	}
}

func TestFaultsOfAScenario(t *testing.T) {
	s := newServer(t, map[string]string{"scenarios/down.yaml": scenario("state: {}\nfaults: [{ kind: server-error, op: orgs/get, status: 500 }]")})
	s.Handle("orgs/get", getOrg)
	h := s.Handler()
	call := func(want int, when string) {
		t.Helper()
		if w := send(t, h, "GET /orgs/example-org", ""); w.Code != want {
			t.Errorf("%s: %d, want %d", when, w.Code, want)
		}
	}
	send(t, h, "POST /_emu/reset", `{"scenario": "down"}`)
	call(500, "after the scenario")
	send(t, h, "POST /_emu/reset", "")
	call(200, "after a reset")
	send(t, h, "POST /_emu/seed", scenario("state: {}\nfaults: [{ kind: status, op: orgs/get, times: 1, status: 404 }]"))
	call(404, "after a seed")
	call(200, "after the seed's one time")
}

func TestLatency(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("orgs/get", getOrg)
	h := s.Handler()
	plant(t, h, `{"kind": "latency", "op": "*", "times": 1, "delay": "80ms"}, {"kind": "status", "op": "*", "status": 401}`)
	began := time.Now()
	if w := send(t, h, "GET /orgs/example-org", ""); w.Code != 401 || time.Since(began) < 80*time.Millisecond {
		t.Errorf("%d after %v: a delay comes with the other fault", w.Code, time.Since(began))
	}
}

// A delay ends with the client that waited for it.
func TestADelayWithoutAClient(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("orgs/get", getOrg)
	plant(t, s.Handler(), `{"kind": "latency", "op": "*", "times": 1, "delay": "60s"}`)
	server := httptest.NewServer(s.Handler())
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/orgs/example-org", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := http.DefaultTransport.RoundTrip(req); err == nil {
		_ = resp.Body.Close()
		t.Error("there is an answer")
	}
	began := time.Now()
	server.Close() // which waits for every request
	if took := time.Since(began); took > 10*time.Second {
		t.Errorf("the emulator goes on for %v", took)
	}
}

// The faults of a scenario are checked like those of the admin API, before anything of it is applied.
func TestAScenarioWithAFaultThatIsRefused(t *testing.T) {
	text := scenario("state: {}\nfaults: [{ kind: status, op: orgs/get, status: 409 }]")
	const want = "faults[0].status: orgs/get does not list the status 409"
	if err := CheckScenario(contractWith(t, nil), "test.yaml", []byte(text)); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("the check gives %v", err)
	}
	h := newServer(t, nil).Handler()
	if w := send(t, h, "POST /_emu/seed", text); w.Code != 422 || decode(t, w)["at"] != "faults[0].status" {
		t.Errorf("a seed gives %d %s", w.Code, w.Body)
	}
}

func TestAResetGivesTheBudgetBack(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("orgs/get", getOrg)
	h := s.Handler()
	left := func() string {
		return send(t, h, "GET /orgs/example-org", "").Header().Get("X-RateLimit-Remaining")
	}
	if first, second := left(), left(); first != "4999" || second != "4998" {
		t.Errorf("the budget is %s, and then %s", first, second)
	}
	send(t, h, "POST /_emu/reset", "")
	if again := left(); again != "4999" {
		t.Errorf("after a reset the budget is %s", again)
	}
}

func TestFaultsThatAreRefused(t *testing.T) {
	bare := strings.Replace(read(t, "scope.json"), `"faults": ["rate-limit", "server-error"]`, `"faults": []`, 1)
	all := read(t, "harness.yaml")
	noLimits := all[:strings.Index(all, "rateLimit:")] + all[strings.Index(all, "requiredResponseHeaders"):]
	for _, tc := range []struct {
		files map[string]string
		fault string
		want  string // empty: accepted
	}{
		{nil, `{"kind": "status", "op": "orgs/get", "status": 409}`, "faults[0].status: orgs/get does not list the status 409"},
		{nil, `{"kind": "status", "op": "*", "status": 422}`, "faults[0].status: orgs/get does not list the status 422"},
		{nil, `{"kind": "status", "op": "*", "status": 401}`, ""},
		{nil, `{"kind": "status", "op": "orgs/sso", "status": 401}`, "faults[0].op: orgs/sso is not in the scope"},
		{nil, `{"kind": "server-error", "op": "orgs/get", "status": 404}`, "faults[0].status: must be from 500 to 599"},
		{nil, `{"kind": "latency", "op": "orgs/get", "delay": "91s"}`, "faults[0].delay: is longer than 1m30s"},
		{nil, `{"kind": "latency", "op": "orgs/get", "delay": "90s"}`, ""},
		{nil, `{"kind": "server-error", "op": "orgs/get"}`, "faults[0].status: is missing"},
		{map[string]string{"scope.json": bare}, `{"kind": "server-error", "op": "orgs/get", "status": 503}`, "faults[0].status: orgs/get does not list the status 503"},
		{map[string]string{"scope.json": bare}, `{"kind": "server-error", "op": "apps/create-installation-access-token", "status": 503}`, ""}, // GitHub declares it
		{map[string]string{"scope.json": bare}, `{"kind": "rate-limit", "op": "orgs/get", "resetIn": "1s"}`, ""},                              // a 403 is listed
		{map[string]string{"scope.json": bare}, `{"kind": "disconnect", "op": "*"}`, ""},
		{map[string]string{"scope.json": bare, "harness.yaml": noLimits}, `{"kind": "rate-limit", "op": "*", "resetIn": "1s"}`, "faults[0].kind: harness.yaml has no rateLimit"},
	} {
		h := newServer(t, tc.files).Handler()
		w := send(t, h, "PUT /_emu/faults", `{"faults": [`+tc.fault+`]}`)
		if tc.want == "" {
			if w.Code != 204 {
				t.Errorf("%s: %d %s", tc.fault, w.Code, w.Body)
			}
			continue
		}
		body := decode(t, w)
		at, _ := body["at"].(string)
		if got, _ := body["error"].(string); w.Code != 422 || !strings.HasPrefix(at+": "+got, tc.want) {
			t.Errorf("%s: %d %s, want %q", tc.fault, w.Code, w.Body, tc.want)
		}
	}
}

func TestDisconnect(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("orgs/get", getOrg)
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	call := func(headers ...string) (status int, fault string) { // 0 when the connection ends
		req, err := http.NewRequest(http.MethodGet, server.URL+"/orgs/example-org", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+knownToken)
		for _, h := range headers {
			req.Header.Set(h, "x")
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			return 0, ""
		}
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header.Get(contract.FaultHeader)
	}
	plant(t, s.Handler(), `{"kind": "disconnect", "op": "orgs/get", "times": 2}`)
	if status, _ := call(); status != 0 {
		t.Errorf("a client without the proxy gets %d", status)
	}
	if _, fault := call("X-Forwarded-Host"); fault != contract.FaultDisconnect {
		t.Errorf("the proxy is told %q", fault)
	}
	if status, _ := call(); status != 200 {
		t.Errorf("afterwards: %d", status)
	}
}
