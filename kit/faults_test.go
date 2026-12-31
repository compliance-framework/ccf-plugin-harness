package kit

import (
	"context"
	"fmt"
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
		{nil, `{"kind": "status", "op": "repos/get-content", "where": {"repo": "app", "ref": "main"}, "status": 403}`, ""},
		{nil, `{"kind": "status", "op": "teams/list", "where": {"repo": "app"}, "status": 403}`, "faults[0].where.repo: is no parameter of teams/list, which has org, page, per_page, team_type"},
		{nil, `{"kind": "latency", "op": "teams/list", "where": {"organization": "app"}, "delay": "1s"}`, "faults[0].where.organization: is no parameter of teams/list"},
		{nil, `{"kind": "status", "op": "*", "where": {"org": "app"}, "status": 401}`, "faults[0].where.org: is no parameter of repos/get-content, which has owner, path, ref, repo. With op: \"*\" every operation needs it"},
		{nil, `{"kind": "query-error", "op": "Query.organization", "where": {"login": "app"}}`, ""},
		{nil, `{"kind": "status", "op": "orgs/get", "status": 403, "code": "access_denied"}`, "faults[0].code: the errorEnvelope of rest in harness.yaml has no {{.Code}}"},
		{nil, `{"kind": "latency", "op": "orgs/get", "delay": "1s", "code": "access_denied"}`, "faults[0].code: does not belong to latency"},
		{nil, `{"kind": "status", "op": "orgs/get", "where": {}, "status": 403}`, "faults[0].where: names no parameter"},
		{nil, `{"kind": "status", "op": "orgs/get", "where": {"org": ["app"]}, "status": 403}`, "faults[0].where.org: must be a text, a number, or true or false"},
		{nil, `{"kind": "status", "op": "orgs/get", "where": {"org": null}, "status": 403}`, "faults[0].where.org: must not be null"},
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

// The code of the vendor comes from the fault, from the handler, or from harness.yaml.
func TestTheCodeOfAFault(t *testing.T) {
	coded := strings.Replace(read(t, "harness.yaml"), `status: "{{.Status}}" }`, `status: "{{.Code}}" }`+"\n    codes: { 403: access_denied }", 1)
	s := newServer(t, map[string]string{"harness.yaml": coded})
	s.Handle("orgs/get", func(*Request) (*Response, error) { return nil, Coded(403, "quota_exceeded", "no") })
	h := s.Handler()
	for _, tc := range []struct{ fault, want string }{
		{`{"kind": "status", "op": "orgs/get", "status": 403}`, "access_denied"},
		{`{"kind": "status", "op": "orgs/get", "status": 403, "code": "org_locked"}`, "org_locked"},
		{`{"kind": "server-error", "op": "orgs/get", "status": 503, "code": "slow_down"}`, "slow_down"},
		{"", "quota_exceeded"},
	} {
		if w := send(t, h, "PUT /_emu/faults", `{"faults": [`+tc.fault+`]}`); w.Code != 204 {
			t.Fatalf("%s: %d %s", tc.fault, w.Code, w.Body)
		}
		if got := decode(t, send(t, h, "GET /orgs/example-org", ""))["status"]; got != tc.want {
			t.Errorf("%s: the code is %v, want %s", tc.fault, got, tc.want)
		}
	}

	// orgs/list-members has a form of its own for 422, without a place for a code.
	h = newServer(t, map[string]string{"harness.yaml": coded}).Handler()
	if w := send(t, h, "PUT /_emu/faults", `{"faults": [{"kind": "status", "op": "orgs/list-members", "status": 422, "code": "quota_exceeded"}]}`); w.Code != 422 || decode(t, w)["at"] != "faults[0].code" {
		t.Errorf("a code that no answer shows: %d %s", w.Code, w.Body)
	}
	s = newServer(t, map[string]string{"harness.yaml": coded})
	s.Handle("orgs/list-members", func(*Request) (*Response, error) { return nil, Coded(422, "quota_exceeded", "no") })
	if w := send(t, s.Handler(), "GET /orgs/example-org/members", ""); w.Code != 500 || !strings.HasPrefix(w.Header().Get(contract.ErrorHeader), "code at ") {
		t.Errorf("a handler with a code that no answer shows: %d %v", w.Code, w.Header())
	}

	s = newServer(t, map[string]string{"harness.yaml": coded}) // whose errors have no members of their own
	s.Handle("orgs/get", func(*Request) (*Response, error) { return nil, Coded(403, "quota_exceeded", "no", Object{"left": 1}) })
	if w := send(t, s.Handler(), "GET /orgs/example-org", ""); w.Code != 500 || !strings.HasPrefix(w.Header().Get(contract.ErrorHeader), "members at ") {
		t.Errorf("members in an error that is none of AWS: %d %v", w.Code, w.Header())
	}

	s = newServer(t, nil) // without a place for it
	s.Handle("orgs/get", func(*Request) (*Response, error) { return nil, Coded(403, "quota_exceeded", "no") })
	if w := send(t, s.Handler(), "GET /orgs/example-org", ""); w.Code != 500 || !strings.HasPrefix(w.Header().Get(contract.ErrorHeader), "code at ") {
		t.Errorf("%d %v", w.Code, w.Header())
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

// A fault with where is for the calls that have these parameters, and it counts no other one.
func TestFaultsForOneObject(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("orgs/get", func(*Request) (*Response, error) { return JSON(200, map[string]any{}), nil })
	s.Handle("teams/list", func(r *Request) (*Response, error) { return Page(r, []Object{}) })
	h := s.Handler()
	const one, other, teams = "GET /orgs/app", "GET /orgs/quiet", "GET /orgs/app/teams"
	for _, tc := range []struct {
		faults string
		calls  []string // a call and its status
	}{
		{`{"kind": "status", "op": "orgs/get", "where": {"org": "app"}, "status": 403}`, []string{other + " 200", one + " 403", teams + " 200", one + " 403"}},
		{`{"kind": "status", "op": "orgs/get", "where": {"org": "app"}, "times": 1, "status": 403}`, []string{other + " 200", one + " 403", one + " 200"}},
		{`{"kind": "status", "op": "orgs/get", "where": {"org": "app"}, "after": 1, "status": 403}`, []string{other + " 200", other + " 200", one + " 200", other + " 200", one + " 403"}},
		{`{"kind": "server-error", "op": "orgs/get", "where": {"org": "a b/c"}, "status": 503}`, []string{"GET /orgs/a%20b%2Fc 503", "GET /orgs/a%20b 200"}},
		{`{"kind": "disconnect", "op": "orgs/get", "where": {"org": "quiet"}}`, []string{one + " 200"}},
		// The query has the names and the values that were sent.
		{`{"kind": "status", "op": "teams/list", "where": {"org": "app", "per_page": 100}, "status": 403}`,
			[]string{teams + " 200", teams + "?per_page=10 200", teams + "?per_page=100 403", teams + "?page=2&per_page=100 403", "GET /orgs/quiet/teams?per_page=100 200"}},
	} {
		plant(t, h, tc.faults)
		for i, call := range tc.calls {
			at := strings.LastIndex(call, " ")
			if w := send(t, h, call[:at], ""); strconv.Itoa(w.Code) != call[at+1:] {
				t.Errorf("%s, call %d: %s gives %d %s", tc.faults, i+1, call, w.Code, w.Body)
			}
		}
	}
}

func TestFaultsForOneObjectOfGraphQL(t *testing.T) {
	s := graphServer(t, []contract.ScopeOperation{{ID: "Query.org", Fields: []string{"Org.teams"}, Errors: []int{401}}, {ID: "Query.search"}})
	s.Field("Query.org", func(_ *Request, _ Object, args map[string]any) (any, error) {
		return Object{"login": args["login"]}, nil
	})
	h := s.Handler()
	plant(t, h, `{"kind": "query-error", "op": "Query.org", "where": {"login": "acme"}, "times": 1}`)
	for i, tc := range []struct{ login, fault string }{{"other", ""}, {"acme", contract.FaultQueryError}, {"acme", ""}} {
		answer, header := graph(t, h, `query($l: String!) { org(login: $l) { login } }`, map[string]any{"l": tc.login})
		if got := header.Get(contract.FaultHeader); got != tc.fault {
			t.Errorf("call %d, for %s: the fault is %q, with %s", i+1, tc.login, got, answer)
		}
	}
	for where, want := range map[string]string{`"Org.teams.first": 2`: "", `"first": 2`: "is no parameter of Query.org, which has Org.teams.after, Org.teams.before, Org.teams.first, Org.teams.kind, Org.teams.last, login"} {
		w := send(t, h, "PUT /_emu/faults", `{"faults": [{"kind": "query-error", "op": "Query.org", "where": {`+where+`}}]}`)
		if want == "" && w.Code == 204 {
			continue
		}
		if got := decode(t, w)["error"]; got != want {
			t.Errorf("%s: %d with %v, want %q", where, w.Code, got, want)
		}
	}
}

// The emulator tells how often each fault answered, as it was planted.
func TestTheHitsOfFaults(t *testing.T) {
	s := newServer(t, map[string]string{"scenarios/down.yaml": scenario("faults: [{ kind: status, op: teams/list, where: { org: app, per_page: 100 }, status: 403 }]")})
	s.Handle("orgs/get", getOrg)
	h := s.Handler()
	hits := func(headers ...string) string {
		t.Helper()
		w := send(t, h, "GET /_emu/faults", "", headers...)
		if w.Code != 200 {
			return strconv.Itoa(w.Code)
		}
		list, err := contract.ParsePlantedFaults("faults.json", w.Body.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		out := ""
		for _, f := range list.Faults {
			out += fmt.Sprintf("%s of %s %v: %d; ", f.Kind, f.Op, f.Where, f.Hits)
		}
		return out
	}
	if got := hits(); got != "" || !strings.Contains(send(t, h, "GET /_emu/faults", "").Body.String(), `"faults": []`) {
		t.Errorf("without a fault: %s", got)
	}
	plant(t, h, `{"kind": "server-error", "op": "orgs/get", "times": 2, "status": 503}, {"kind": "status", "op": "orgs/get", "after": 1, "status": 404}, {"kind": "latency", "op": "*", "delay": "1ms"}`)
	for range 3 {
		send(t, h, "GET /orgs/example-org", "")
	}
	if got := hits(); got != "server-error of orgs/get map[]: 2; status of orgs/get map[]: 1; latency of * map[]: 3; " {
		t.Errorf("got %s", got)
	}
	send(t, h, "POST /_emu/reset", `{"scenario": "down"}`)
	if got := hits(); got != "status of teams/list map[org:app per_page:100]: 0; " {
		t.Errorf("after a reset: %s", got)
	}
	for _, header := range []string{"Host: evil.example.com", "Origin: https://evil.example", "Sec-Fetch-Site: cross-site"} {
		if got := hits(header); got != "403" {
			t.Errorf("%s: %s", header, got)
		}
	}
}
