package e2e

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const secondRule = `  - id: org_second_rule
    package: compliance_framework.org_owners_limited
    repo: plugin-reference-policies
    subject: organization
    title: Another rule in the same package
    practice: least-privilege
    why: Something else
    inputs: [settings.two_factor_requirement_enabled]
    violations: [{ id: second_rule, when: Never }]
    cwe: [CWE-250]
    risk: { likelihood: moderate, impact: high }
    parameters: []
    scenarios: { pass: a, fail: b }
skipped: []`

func copied(t *testing.T, from string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), filepath.Base(from))
	if err := os.CopyFS(dir, os.DirFS(from)); err != nil {
		t.Fatal(err)
	}
	return dir
}

func put(t *testing.T, file, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func replaced(t *testing.T, file, from, to string) string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(data), from) {
		t.Fatalf("%s has no %q, %v", file, from, err)
	}
	return strings.Replace(string(data), from, to, 1)
}

// Two checks of one package share their evidence. The rule of the second one does not exist, and the first one's violation is
// no proof of it.
func TestTwoChecksOfOnePackage(t *testing.T) {
	t.Parallel()
	manifest := filepath.Join(t.TempDir(), "scope.yaml")
	put(t, manifest, replaced(t, "testdata/scope.yaml", "skipped: []", secondRule))
	policies := copied(t, "testdata/plugin-reference-policies")
	for _, outcome := range []string{"pass", "fail"} {
		text := replaced(t, "testdata/plugin-reference-policies/scenarios/org_owners_limited/"+outcome+".yaml", "id: org_owners_limited,", "id: org_second_rule,")
		put(t, filepath.Join(policies, "scenarios/org_second_rule", outcome+".yaml"), text)
	}
	r, _, err := do(t, newFake(t, "shared-package"), func(o *Options) { o.Manifest, o.Policies = manifest, []string{policies} })
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Failures) != 1 || r.Checks.Passed != 4 || r.Checks.Failed != 1 {
		t.Fatalf("%+v, %+v", r.Checks, r.Failures)
	}
	f := r.Failures[0]
	if f.Kind != "evidence-violation" || f.Check != "org_second_rule" || !strings.HasSuffix(f.Expected, ": second_rule") || f.Got != "too_many_owners" {
		t.Errorf("%+v", f)
	}
	for _, round := range r.Rounds {
		if slices.Contains(round.Scenarios, "org_owners_limited/fail") && slices.Contains(round.Scenarios, "org_second_rule/fail") {
			t.Error("the two are in one round")
		}
	}
}

// What nothing judges is said: evidence of a policy without a check, for a subject without a scenario, a violation of the plan
// that no evidence had, and one that the plan does not have. None of the notes has a name of the vendor's.
func TestNotesOnEvidence(t *testing.T) {
	t.Parallel()
	const (
		unnamed   = "compliance_framework.code_owners has evidence for 2 more subjects that no scenario names, and nothing judges it"
		unplanned = "there is evidence of policies that no check of the plan has, and nothing judges it: compliance_framework.unplanned"
		extra     = "org_owners_limited: in its scenario fail the evidence has 2 more violations that the plan does not have for this policy"
		missing   = "org_owners_limited: no evidence had owner_left, bot_as_owner, which the plan has for it, so nothing shows that the policy finds it. Its scenario fail can have the state for all of them"
	)
	about := func(n string) bool { return strings.Contains(n, "evidence") }
	planned := func(o *Options) {
		o.Manifest = filepath.Join(t.TempDir(), "scope.yaml")
		put(t, o.Manifest, replaced(t, "testdata/scope.yaml", "when: There are more than max_owners }", "when: There are more than max_owners }, { id: owner_left, when: One has left }, { id: bot_as_owner, when: One is a bot }"))
	}
	for fault, c := range map[string]struct {
		change func(*Options)
		want   []string
		kinds  []string
	}{
		"":                   {nil, nil, nil},
		"evidence-of-more":   {nil, []string{unnamed, unplanned}, nil},
		"violations-of-more": {nil, []string{extra}, nil},
		"several-violations": {planned, []string{missing}, []string{"risk-template-missing"}},
	} {
		r, _, err := do(t, newFake(t, fault), c.change)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, n := range r.Notes {
			if about(n) {
				got = append(got, n)
			}
		}
		slices.Sort(got)
		if want := slices.Sorted(slices.Values(c.want)); !slices.Equal(got, want) || !slices.Equal(kinds(r), c.kinds) {
			t.Errorf("%s: %v with the notes %q, want %q", fault, kinds(r), got, want)
		}
		if data, _ := json.Marshal(r); strings.Contains(string(data), "secret-") || strings.Contains(string(data), "-owner\"") {
			t.Errorf("%s: the report has a value: %s", fault, data)
		}
	}
}

// What a configuration cannot show is said: that a check fails, when the run is in the first round alone, and what a policy
// does without the values of policyData.
func TestNotesOnTheConfigurations(t *testing.T) {
	t.Parallel()
	const app = "run app is in the first round only, which has the scenario pass alone of "
	for from, c := range map[string]struct {
		to   string
		want []string
	}{
		"kind: PluginE2E": {"kind: PluginE2E", []string{app + "org_two_factor_required, org_owners_limited, org_addresses_named, repo_code_owners_present. "}},
		"rounds: first\n": {"rounds: first\n    without: [org_addresses_named]\n", []string{app + "org_two_factor_required, org_owners_limited, repo_code_owners_present. "}},
		"rounds: first":   {"rounds: all", nil},
		"  - name: token\n": {"  - name: token\n    policyData: { max_owners: 3, by: { team: 7 } }\n    policyBehavior: { some-policies: [organization] }\n",
			[]string{app, "run token sets by, max_owners in policyData, ", "run token sets policyBehavior for some-policies, "}},
	} {
		plugin := copied(t, "testdata/plugin-reference")
		file := filepath.Join(plugin, "e2e/plugin.yaml")
		put(t, file, replaced(t, file, from, c.to))
		f := newFake(t, "")
		r, _, err := do(t, f, func(o *Options) { o.Plugin = plugin })
		if err != nil || r.Result != "passed" {
			t.Fatal(r, err)
		}
		var got []string
		for _, n := range r.Notes {
			if strings.HasPrefix(n, "run ") {
				got = append(got, n)
			}
		}
		slices.Sort(got)
		if !slices.EqualFunc(got, c.want, strings.HasPrefix) {
			t.Errorf("%s: %q, want %q", c.to, got, c.want)
		}
		// The agent gets a number as one, also inside of an object.
		if len(got) == 3 && (!strings.Contains(f.configs[0], `"max_owners": 3`) || !strings.Contains(f.configs[0], `"team": 7`)) {
			t.Errorf("the agent got %s", f.configs[0])
		}
	}
}

// An id that the plan does not have can hold a value of the vendor's.
func TestAViolationWithAValue(t *testing.T) {
	t.Parallel()
	r, _, err := do(t, newFake(t, "evidence-violation"), nil)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(r)
	if f := r.Failures[0]; f.Got != "1 that the plan does not name" || strings.Contains(string(data), "example-owner") {
		t.Errorf("%+v", f)
	}
}

// A client that asks for a hundred items gets a second page all the same.
func TestAClientWithLargePages(t *testing.T) {
	t.Parallel()
	r, _, err := do(t, newFake(t, "large-pages"), nil)
	if err != nil || r.Result != "passed" {
		t.Errorf("%+v, %v", r, err)
	}
}

// through puts something between the run and the emulator's admin API.
func (f *fake) through(change func(w http.ResponseWriter, r *http.Request, next http.Handler)) {
	next := f.emulator.Config.Handler
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { change(w, r, next) }))
	f.t.Cleanup(front.Close)
	f.admin = front.URL + "/_emu"
}

// An emulator with an older kit cannot split a page: the run says so, and what it did not see is still no success.
func TestAnEmulatorWithAnOlderKit(t *testing.T) {
	t.Parallel()
	for fault, want := range map[string][]string{"large-pages": {"page-not-followed"}, "": nil} {
		f := newFake(t, fault)
		f.through(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.URL.Path == "/_emu/reset" {
				body, _ := io.ReadAll(r.Body)
				if strings.Contains(string(body), "splitPages") {
					w.WriteHeader(http.StatusUnprocessableEntity)
					return
				}
				r.Body = io.NopCloser(strings.NewReader(string(body)))
			}
			next.ServeHTTP(w, r)
		})
		r, _, err := do(t, f, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := kinds(r); !slices.Equal(got, want) || !slices.ContainsFunc(r.Notes, func(n string) bool { return strings.HasPrefix(n, "the emulator was built with an older kit") }) {
			t.Errorf("%q: %v, notes %q", fault, got, r.Notes)
		}
		for _, one := range r.Failures {
			if one.Got != "none, and no answer said that there is one" || one.Facts["pagination"] == nil {
				t.Errorf("%+v", one)
			}
		}
	}
}

// The evidence can be right by chance when the emulator does not have what the scenario writes.
func TestAScenarioThatIsNotThere(t *testing.T) {
	t.Parallel()
	f := newFake(t, "")
	f.through(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path != "/_emu/state" {
			next.ServeHTTP(w, r)
			return
		}
		answer := httptest.NewRecorder()
		next.ServeHTTP(answer, r)
		var state map[string]map[string]map[string]any
		if err := json.Unmarshal(answer.Body.Bytes(), &state); err != nil {
			t.Error(err)
		}
		state["organization"]["example-org"]["two_factor_requirement_enabled"] = nil
		_ = json.NewEncoder(w).Encode(state)
	})
	r, _, err := do(t, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := kinds(r); !slices.Equal(got, []string{"scenario-not-applied"}) || r.Checks.Failed != 1 || r.Result != "failed" {
		t.Errorf("%v, %+v", got, r.Checks)
	}
}

// What a run of the agent left to say is in the report, and no line of its log.
func TestNotesOfARun(t *testing.T) {
	t.Parallel()
	r, _, err := do(t, newFake(t, "error-and-zero"), nil)
	if err != nil || r.Result != "passed" {
		t.Fatal(r, err)
	}
	notes := strings.Join(r.Notes, "\n")
	for _, want := range []string{"round 1, run token: the agent ended with 0, and its log has 1 lines that tell of an error, see rounds/1-token/agent.log", "declared, and in no answer"} {
		if !strings.Contains(notes, want) {
			t.Errorf("the notes have no %q:\n%s", want, notes)
		}
	}
	if strings.Contains(notes, "could not be listed") {
		t.Error("a line of the log is in the report")
	}
	seen := map[string]bool{}
	for _, n := range r.Notes {
		text, _, _ := strings.Cut(n, " (round")
		if seen[text] {
			t.Errorf("twice: %s", n)
		}
		seen[text] = true
	}
}

func TestTheReportSaysWhatWithoutLeavesOut(t *testing.T) {
	t.Parallel()
	plugin := copied(t, "testdata/plugin-reference")
	file := filepath.Join(plugin, "e2e/plugin.yaml")
	put(t, file, replaced(t, file, "rounds: first\n", "rounds: first\n    without: [org_addresses_named, org_owners_limited, org_two_factor_required, repo_code_owners_present]\n"))
	r, _, err := do(t, newFake(t, "app-sends-nothing"), func(o *Options) { o.Plugin = plugin })
	if err != nil {
		t.Fatal(err)
	}
	for _, round := range r.Rounds {
		if want := map[string]int{"token": 0, "app": 4}[round.Run]; len(round.Without) != want || want > 0 && !slices.Equal(round.Without, round.Scenarios) {
			t.Errorf("%+v", round)
		}
	}
}

// A run judges what it built itself: no other one pushes to its tag, and its repeat has the same one.
func TestTheTagOfARun(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for range 2 {
		f := newFake(t, "")
		f.tool("gooci", `for last; do :; done; echo "$last" >> `+filepath.Join(f.dir, "pushed"))
		if _, _, err := do(t, f, nil); err != nil {
			t.Fatal(err)
		}
		tag := f.tags[0]
		if len(slices.Compact(f.tags)) != 1 || seen[tag] {
			t.Errorf("the tags %v, after %v", f.tags, slices.Collect(maps.Keys(seen)))
		}
		seen[tag] = true
		pushed, err := os.ReadFile(filepath.Join(f.dir, "pushed"))
		if want := "localhost:50000/plugin-reference:" + tag + "\nlocalhost:50000/plugin-reference-policies:" + tag + "\n"; err != nil || string(pushed) != want {
			t.Errorf("pushed %s, want %s, %v", pushed, want, err)
		}
	}
}

// Both types of a plan can have the same labels, and one check can be on each.
func TestIsFor(t *testing.T) {
	is := func(pairs ...string) (c component) {
		for i := 0; i < len(pairs); i += 2 {
			c.Identity = append(c.Identity, struct {
				Key   string `json:"key"`
				Value string `json:"value"`
			}{pairs[i], pairs[i+1]})
		}
		return c
	}
	s := &scenario{check: contract.Check{ID: "a"}, doc: &contract.Scenario{Check: &contract.ScenarioCheck{Subject: map[string]string{"host": "h"}}}, wider: [][]string{{"host", "disk"}}}
	for name, c := range map[string]struct {
		labels string
		about  []component
		want   bool
	}{
		"the subject":                              {`{"name": "host", "value": "h"}`, []component{is("host", "H")}, true},
		"another value":                            {`{"name": "host", "value": "i"}`, nil, false},
		"a part of it":                             {`{"name": "host", "value": "h"}`, []component{is("host", "h"), is("host", "h", "disk", "d")}, false},
		"another type that it belongs to":          {`{"name": "host", "value": "h"}, {"name": "owner", "value": "o"}`, []component{is("host", "h"), is("owner", "o")}, true},
		"a type with a label of the subject's":     {`{"name": "host", "value": "h"}, {"name": "owner", "value": "o"}`, []component{is("owner", "o")}, false},
		"no component":                             {`{"name": "host", "value": "h"}`, nil, true},
		"no component, and the labels of a part":   {`{"name": "host", "value": "h"}, {"name": "disk", "value": "d"}`, nil, false},
		"no component, and a label that says more": {`{"name": "host", "value": "h"}, {"name": "owner", "value": "o"}`, nil, true},
	} {
		var e evidence
		if err := json.Unmarshal([]byte(`{"labels": [{"name": "_policy", "value": "compliance_framework.a"}, `+c.labels+`]}`), &e); err != nil {
			t.Fatal(err)
		}
		e.about = c.about
		if got := s.isFor(e); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A type is told by the identity labels of what the API took the evidence for, or by those of the evidence.
func TestIsOfType(t *testing.T) {
	in := &inputs{manifest: &contract.Manifest{Subjects: []contract.Subject{{Type: "host", IdentityLabels: []string{"host"}}, {Type: "disk", IdentityLabels: []string{"host", "disk"}}, {Type: "owner", IdentityLabels: []string{"owner"}}}}}
	for name, c := range map[string]struct {
		text string // the labels of the evidence, and after a | the identity labels of each component
		want string // the types
	}{
		"a host":                         {"host|Host", "host"},
		"a disk":                         {"host disk|host disk", "disk"},
		"a host with a label":            {"host owner|host", "host"},
		"both":                           {"host disk|host,host disk", "disk"},
		"two that are apart":             {"host owner|host,owner", "host owner"},
		"none of the plan":               {"host|rack", ""},
		"a host that nobody took":        {"host", "host"},
		"a disk that nobody took":        {"host disk", "disk"},
		"with no label of any":           {"rack", ""},
		"what the API says goes first":   {"host disk|host", "host"},
		"an owner of a disk nobody took": {"host disk owner", "disk owner"},
	} {
		labels, about, _ := strings.Cut(c.text, "|")
		var e evidence
		pairs := func(names, key string) string {
			var out []string
			for n := range strings.FieldsSeq(names) {
				out = append(out, `{"`+key+`": "`+n+`", "value": "x"}`)
			}
			return "[" + strings.Join(out, ", ") + "]"
		}
		if err := json.Unmarshal([]byte(`{"labels": `+pairs(labels, "name")+`}`), &e); err != nil {
			t.Fatal(err)
		}
		if about != "" {
			for one := range strings.SplitSeq(about, ",") {
				var c component
				if err := json.Unmarshal([]byte(`{"identity": `+pairs(one, "key")+`}`), &c); err != nil {
					t.Fatal(err)
				}
				e.about = append(e.about, c)
			}
		}
		var got []string
		for _, s := range in.manifest.Subjects {
			if in.isOfType(e, s) {
				got = append(got, s.Type)
			}
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %v, want %s", name, got, c.want)
		}
	}
}

// The plan can say why a plugin stops before the end of a list. The run says it, and fails for any other list all the same.
func TestAPluginThatStopsEarly(t *testing.T) {
	t.Parallel()
	const why = "newest first, until older than 90 days"
	const teams, members = `list-teams", pagination: link-header`, `list-organization-members", pagination: link-header`
	stopped := []string{"teams/list: a list was not read to its end, and the plan says why: " + why, "teams/list: no run asked for a page after the first, and the plan says why: " + why}
	for name, c := range map[string]struct {
		fault, on string
		notes     []string
		kinds     []string
	}{
		"it stops":            {"coverage", teams, stopped, nil},
		"it reads all":        {"", teams, []string{"teams/list: every list with a next page was read to its end, so stopsEarly in the plan was not needed here"}, nil},
		"the key is anothers": {"coverage", members, []string{"orgs/list-members: every list with"}, []string{"gate/coverage", "page-not-followed"}},
	} {
		f := newFake(t, c.fault)
		scope := filepath.Join(f.ContractDir(), "scope.json")
		put(t, scope, replaced(t, scope, strings.Replace(c.on, "pagination: link", `"pagination": "link`, 1)+`"`, strings.Replace(c.on, "pagination: link", `"stopsEarly": "`+why+`", "pagination": "link`, 1)+`"`))
		r, _, err := do(t, f, func(o *Options) {
			o.Manifest = filepath.Join(t.TempDir(), "scope.yaml")
			put(t, o.Manifest, replaced(t, "testdata/scope.yaml", c.on, c.on+", stopsEarly: \""+why+"\""))
		})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := kinds(r); !slices.Equal(got, c.kinds) {
			t.Errorf("%s: the failures are %v", name, got)
		}
		var notes []string
		for _, n := range r.Notes {
			if strings.Contains(n, "stopsEarly") || strings.Contains(n, "the plan says why") {
				notes = append(notes, n)
			}
		}
		if slices.Sort(notes); !slices.EqualFunc(notes, c.notes, strings.HasPrefix) {
			t.Errorf("%s: the notes are %q", name, notes)
		}
	}
}

// An operation whose lists went on in one place and never in another is told, by the names of its parameters.
func TestListsThatHadOnePage(t *testing.T) {
	t.Parallel()
	lists := func(all ...contract.ListsRead) *turn {
		return &turn{coverage: &contract.CoverageReport{Operations: []contract.OperationCoverage{{Op: "Query.org", OK: 1, PagesFollowed: 1, Lists: all}}}}
	}
	const outer, inner = "Query.org", "Team.members"
	const rest = " a next page, so nothing shows that the plugin would ask for it. A scenario with more objects there shows it"
	for name, c := range map[string]struct {
		turns []*turn
		want  []string
	}{
		"each had one":        {[]*turn{lists(contract.ListsRead{List: outer, Read: 1, Paged: 1}, contract.ListsRead{List: inner, Read: 1, Paged: 1})}, nil},
		"the inner had none":  {[]*turn{lists(contract.ListsRead{List: outer, Read: 1, Paged: 1}, contract.ListsRead{List: inner, Read: 1})}, []string{"Query.org: in no run had the list Team.members" + rest}},
		"in another run":      {[]*turn{lists(contract.ListsRead{List: inner, Read: 1}), lists(contract.ListsRead{List: inner, Read: 1, Paged: 1})}, nil},
		"with a filter":       {[]*turn{lists(contract.ListsRead{List: outer, Read: 1, Paged: 1}, contract.ListsRead{List: outer, With: "role", Read: 1})}, []string{"Query.org: in no run had the list with role" + rest}},
		"one of two values":   {[]*turn{lists(contract.ListsRead{List: outer, With: "role", Read: 2, Paged: 1})}, []string{"Query.org: in no run had 1 of 2 lists with role" + rest}},
		"and all in the next": {[]*turn{lists(contract.ListsRead{List: outer, With: "role", Read: 2, Paged: 1}), lists(contract.ListsRead{List: outer, With: "role", Read: 2, Paged: 2})}, nil},
	} {
		m := &contract.Manifest{Emulator: &contract.ManifestEmulator{Operations: []contract.ManifestOperation{{ScopeOperation: contract.ScopeOperation{ID: "Query.org", Use: contract.UseRead, Pagination: contract.PaginationConnection}}}}}
		r := &run{Options: Options{Say: func(string) {}}, in: &inputs{manifest: m}, turns: c.turns}
		(&findings{r: r}).followed("proxy")
		if !slices.Equal(r.notes, c.want) {
			t.Errorf("%s: %q", name, r.notes)
		}
	}
}
