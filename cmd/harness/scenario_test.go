package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScenarioCheck(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const head = "apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: x, description: x }\nextends: baseline\n"
	file := func(name, text string) string {
		t.Helper()
		name = filepath.Join(dir, name)
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return name
	}
	good := file("pass.yaml", head+"state: { organization: [{ key: example-org, merge: { name: Other } }] }\n")
	key := file("key.yaml", head+"state: { organization: [{ key: none, merge: { name: Other } }] }\n")
	value := file("value.yaml", head+"state: { organization: [{ key: example-org, merge: { name: 3 } }] }\n")
	resource := file("resource.yaml", head+"state: { other: [] }\n")
	form := file("form.yaml", head+"state: {}\nmore: 1\n")
	faults := file("faults.yaml", head+"faults: [{ kind: status, op: teams/list, status: 403 }]\n")
	one := file("one.yaml", head+"faults: [{ kind: status, op: teams/list, where: { org: example-org, per_page: 100 }, status: 403 }]\n")
	nowhere := file("nowhere.yaml", head+"faults: [{ kind: status, op: teams/list, where: { repo: app }, status: 403 }]\n")
	alone := file("alone.yaml", strings.Replace(head, "extends: baseline", "clock: 2026-01-15T12:00:00Z", 1))
	forgotten := file("forgotten.yaml", head)
	const depot = "../../internal/refgrpc"
	crate := file("crate.yaml", head+"state: { crate: [{ key: depots/north/crates/c-1, merge: { sealed: null } }] }\n")
	for _, tc := range []struct {
		args []string
		code int
		want []string
	}{
		{[]string{"--contract", referenceContract, good}, 0, []string{"1 of 1 scenarios apply"}},
		{[]string{"--contract", referenceContract, filepath.Join(referenceContract, "scenarios/baseline.yaml")}, 0, nil},
		{[]string{"--contract", referenceContract, good, key, value, resource, form}, 1, []string{"1 of 5 scenarios apply", key + ": ", "none", value + ": ", resource + ": ", form + ": more"}},
		{[]string{"--contract", depot, crate}, 0, []string{"harness: note: " + crate + ": state.crate[0]: without /sealed, which", "1 of 1 scenarios apply"}},
		{[]string{"--contract", depot, filepath.Join(depot, "scenarios/baseline.yaml")}, 0, []string{"harness: 1 of 1 scenarios apply"}},
		{[]string{"--contract", referenceContract, faults}, 0, []string{"1 of 1 scenarios apply"}},
		{[]string{"--contract", referenceContract, one, nowhere}, 1, []string{"1 of 2 scenarios apply", nowhere + ": faults[0].where.repo: is no parameter of teams/list, which has org, page, per_page, team_type"}},
		{[]string{"--contract", referenceContract, faults, alone}, 1, []string{"1 of 2 scenarios apply", alone + ": state: is missing"}},
		{[]string{"--contract", referenceContract, forgotten}, 1, []string{"0 of 1 scenarios apply", forgotten + ": state: is missing, and so are faults, auth and tokenLife"}},
		{[]string{"--contract", referenceContract}, 2, []string{"name the scenarios"}},
		{[]string{"--contract", referenceContract, filepath.Join(dir, "gone.yaml")}, 2, []string{"gone.yaml"}},
		{[]string{"--contract", dir, good}, 2, []string{"scope.json"}},
		{[]string{good}, 2, []string{"--contract is required"}},
	} {
		code, _, stderr := harness(append([]string{"scenario", "check"}, tc.args...)...)
		if code != tc.code {
			t.Errorf("%v: exit code %d with %s", tc.args, code, stderr)
		}
		for _, want := range tc.want {
			if !strings.Contains(stderr, want) {
				t.Errorf("%v: %s, want %q in it", tc.args, stderr, want)
			}
		}
	}
}
