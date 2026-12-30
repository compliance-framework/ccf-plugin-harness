package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScenarioCheck(t *testing.T) {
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
	for _, tc := range []struct {
		args []string
		code int
		want []string
	}{
		{[]string{"--contract", referenceContract, good}, 0, []string{"1 of 1 scenarios apply"}},
		{[]string{"--contract", referenceContract, filepath.Join(referenceContract, "scenarios/baseline.yaml")}, 0, nil},
		{[]string{"--contract", referenceContract, good, key, value, resource, form}, 1, []string{"1 of 5 scenarios apply", key + ": ", "none", value + ": ", resource + ": ", form + ": more"}},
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
