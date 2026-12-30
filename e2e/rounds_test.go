package e2e

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// place makes a scenario of a check on example-org, with what it adds under state and beside it.
func place(t *testing.T, name, state, more string, reads ...string) *scenario {
	t.Helper()
	id, outcome, _ := strings.Cut(name, "/")
	if state == "" {
		state = " {}"
	}
	data := []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: test, description: A test }\nextends: baseline\nstate:" + state + "\n" + more +
		"\ncheck: { id: " + id + ", outcome: " + outcome + ", subject: { organization: example-org } }\n")
	s := &scenario{check: contract.Check{ID: id}, outcome: outcome, data: data, reads: reads}
	var err error
	if s.doc, err = contract.ParseScenario(name, data); err != nil {
		t.Fatal(err)
	}
	places, err := kit.OpenFootprints(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	if s.writes, err = places.Writes(name, data, time.Now()); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPlanRounds(t *testing.T) {
	const (
		on       = " { organization: [{ key: example-org, merge: { two_factor_requirement_enabled: true } }] }"
		off      = " { organization: [{ key: example-org, merge: { two_factor_requirement_enabled: false } }] }"
		renamed  = " { organization: [{ key: example-org, merge: { name: Other } }] }"
		other    = " { organization: [{ key: other-org, merge: { two_factor_requirement_enabled: false } }] }"
		gone     = " { organization: [{ key: example-org, remove: true }] }"
		team     = " { team: [{ key: example-org/team-1, merge: { name: a } }] }"
		refuses  = "faults: [{ op: orgs/get, kind: server-error, status: 500 }]"
		allFault = "faults: [{ op: '*', kind: server-error, status: 500 }]"
	)
	type s = []string // name, state, more, the operations that it reads
	for name, c := range map[string]struct {
		in   []s
		want string
	}{
		"two rounds for one check":              {[]s{{"a/pass", on, ""}, {"a/fail", off, ""}}, "a/pass | a/fail"},
		"what does not touch goes together":     {[]s{{"a/pass", on, ""}, {"a/fail", off, ""}, {"b/pass", renamed, ""}, {"b/fail", team, ""}}, "a/pass b/pass | a/fail b/fail"},
		"both outcomes in different places":     {[]s{{"a/pass", renamed, ""}, {"a/fail", team, ""}}, "a/pass | a/fail"},
		"the same value from two checks":        {[]s{{"a/pass", on, ""}, {"b/pass", on, ""}}, "a/pass b/pass"},
		"the first round where it fits":         {[]s{{"a/pass", on, ""}, {"b/pass", off, ""}, {"c/pass", off, ""}, {"d/pass", team, ""}}, "a/pass d/pass | b/pass c/pass"},
		"three rounds":                          {[]s{{"a/pass", on, ""}, {"b/pass", off, ""}, {"c/pass", gone, ""}}, "a/pass | b/pass | c/pass"},
		"another object":                        {[]s{{"a/pass", on, ""}, {"b/pass", other, ""}}, "a/pass b/pass"},
		"below what is gone":                    {[]s{{"a/pass", team, ""}, {"b/pass", gone, ""}}, "a/pass | b/pass"},
		"a fault on what another reads":         {[]s{{"a/pass", team, refuses}, {"b/pass", renamed, "", "orgs/get"}}, "a/pass | b/pass"},
		"the same, the other way round":         {[]s{{"b/pass", renamed, "", "orgs/get"}, {"a/pass", team, refuses}}, "b/pass | a/pass"},
		"a fault on what another does not read": {[]s{{"a/pass", team, refuses}, {"b/pass", renamed, "", "teams/list"}}, "a/pass b/pass"},
		"two faults on one operation":           {[]s{{"a/pass", team, refuses}, {"b/pass", renamed, refuses}}, "a/pass | b/pass"},
		"a fault on everything":                 {[]s{{"a/pass", team, allFault}, {"b/pass", renamed, ""}}, "a/pass | b/pass"},
		"tokens that live differently long":     {[]s{{"a/pass", team, "tokenLife: 1m"}, {"b/pass", renamed, "tokenLife: 2m"}, {"c/pass", renamed, ""}}, "a/pass c/pass | b/pass"},
		"nothing at all":                        {nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			var list []*scenario
			for _, in := range c.in {
				list = append(list, place(t, in[0], in[1], in[2], in[3:]...))
			}
			var got []string
			for _, round := range planRounds(list) {
				var names []string
				for _, s := range round {
					names = append(names, s.name())
				}
				got = append(got, strings.Join(names, " "))
			}
			if s := strings.Join(got, " | "); s != c.want {
				t.Errorf("got  %s\nwant %s", s, c.want)
			}
		})
	}
}

// One check can have both outcomes in a round when they are for two subjects.
func TestOneCheckForTwoSubjects(t *testing.T) {
	a, b := place(t, "a/pass", " { team: [{ key: example-org/team-1, merge: { name: a } }] }", ""), place(t, "a/fail", " { organization: [{ key: other-org, merge: { name: a } }] }", "")
	b.doc.Check.Subject = map[string]string{"organization": "other-org"}
	if rounds := planRounds([]*scenario{a, b}); len(rounds) != 1 {
		t.Errorf("%d rounds", len(rounds))
	}
}

func options(t *testing.T) Options {
	t.Helper()
	return Options{Manifest: "testdata/scope.yaml", Plugin: "testdata/plugin-reference", Policies: []string{"testdata/plugin-reference-policies"}, Out: t.TempDir() + "/out", Work: t.TempDir(),
		StackPlugin: "plugin-reference", Wait: 200 * time.Millisecond, Every: 10 * time.Millisecond, Environ: os.Environ(), Say: func(line string) { t.Log(line) }}
}

func TestExpectationsOfThePlan(t *testing.T) {
	o := options(t)
	o.Stack = newFake(t, "")
	in, err := readInputs(t.Context(), o, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range expectations(planRounds(in.scenarios)) {
		got = append(got, fmt.Sprintf("%d %s %s %s %s %v", e.Round, e.Check, e.Expect, e.Policy, e.Scenario, e.Labels["repository"]))
	}
	want := []string{
		"1 org_two_factor_required pass compliance_framework.org_two_factor_required scenarios/org_two_factor_required/pass.yaml ",
		"1 org_owners_limited pass compliance_framework.org_owners_limited scenarios/org_owners_limited/pass.yaml ",
		"1 org_addresses_named pass compliance_framework.org_addresses_named scenarios/org_addresses_named/pass.yaml ",
		"1 repo_code_owners_present pass compliance_framework.code_owners scenarios/repo_code_owners_present/pass.yaml example-app",
		"2 org_two_factor_required fail compliance_framework.org_two_factor_required scenarios/org_two_factor_required/fail.yaml ",
		"2 org_owners_limited fail compliance_framework.org_owners_limited scenarios/org_owners_limited/fail.yaml ",
		"2 org_addresses_named fail compliance_framework.org_addresses_named scenarios/org_addresses_named/fail.yaml ",
		"2 repo_code_owners_present fail compliance_framework.code_owners scenarios/repo_code_owners_present/fail.yaml example-app",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if s := in.scenarios[4]; !slices.Equal(s.reads, []string{"Query.node", "Query.organization"}) {
		t.Errorf("%s reads %v", s.name(), s.reads)
	}
}
