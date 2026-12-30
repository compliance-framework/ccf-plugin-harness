package contract

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// parsers read the fixtures. testdata/good has a file for each, and testdata/bad has <name>.txt with
// what turns that file into a bad one.
var parsers = map[string]func(name string, data []byte) error{
	"bar.yaml":           loader(ParseBar),
	"scope.json":         loader(ParseScope),
	"spec.lock":          loader(ParseLock),
	"rest.index.json":    loader(ParseIndex),
	"graphql.index.json": loader(ParseIndex),
	"harness.yaml":       loader(ParseConfig),

	"creds.json":      loader(ParseCreds),
	"record.json":     loader(ParseRecord),
	"gap-report.json": loader(ParseGapReport),
	"violations.json": loader(ParseViolationReport),
	"coverage.json":   loader(ParseCoverageReport),

	"baseline.yaml": loader(ParseScenario),
	"fail.yaml":     loader(ParseScenario),
	"cases.yaml":    loader(ParseCases),
	"plugin.yaml":   loader(ParsePluginE2E),

	"checks.json":        loader(ParsePolicyChecks),
	"policy-report.json": loader(ParsePolicyReport),

	"github-settings.scope.yaml": loader(ParseManifest),
	"policy-only.scope.yaml":     loader(ParseManifest),
}

func loader[T any](parse func(string, []byte) (*T, error)) func(string, []byte) error {
	return func(name string, data []byte) error { _, err := parse(name, data); return err }
}

func TestGoodFiles(t *testing.T) {
	for name, parse := range parsers {
		data, err := os.ReadFile(filepath.Join("testdata/good", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := parse(name, data); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A case of testdata/bad is
//
//	-- what is wrong
//	the text to replace in the good file, which is there once
//	=>
//	the text to put there
//	? the problem that has to be reported
func TestBadFiles(t *testing.T) {
	for name, parse := range parsers {
		good, err := os.ReadFile(filepath.Join("testdata/good", name))
		if err != nil {
			t.Fatal(err)
		}
		text, err := os.ReadFile(filepath.Join("testdata/bad", name+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		cases := strings.Split("\n"+string(text), "\n-- ")[1:]
		if len(cases) == 0 {
			t.Errorf("%s has no bad case", name)
		}
		for _, c := range cases {
			title, rest, _ := strings.Cut(c, "\n")
			t.Run(name+"/"+title, func(t *testing.T) {
				from, rest, ok := strings.Cut(rest, "\n=>\n")
				to, want, ok2 := strings.Cut("\n"+rest, "\n? ")
				if !ok || !ok2 || strings.Count(string(good), from) != 1 {
					t.Fatalf("the case is not well formed, or %q is not in the good file once", from)
				}
				to, want = strings.TrimPrefix(to, "\n"), strings.TrimSpace(want)
				err := parse(name, []byte(strings.Replace(string(good), from, to, 1)))
				var invalid *InvalidError
				if !errors.As(err, &invalid) {
					t.Fatalf("accepted, or not an InvalidError: %v", err)
				}
				if !strings.Contains(err.Error(), want) {
					t.Errorf("got %q, want %q in it", err, want)
				}
			})
		}
	}
}

// A scenario that extends another can change its faults or its credentials alone. The loader and the schema agree on it.
func TestAScenarioWithoutAState(t *testing.T) {
	const head = "apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: x, description: x }\n"
	const extends, clock, faults = "extends: baseline\n", "clock: 2026-01-15T12:00:00Z\n", "faults: [{ kind: status, op: orgs/get, status: 403 }]\n"
	for text, want := range map[string]string{
		extends + faults: "",
		extends + "faults: [{ kind: status, op: orgs/get, where: { org: 123456789012345678901, x: true }, status: 403 }]\n": "",
		extends + "state: {}\n":            "",
		clock + "state: {}\n":              "",
		clock + faults:                     "state: is missing",
		faults:                             "state: is missing",
		extends:                            "state: is missing, and so are faults, auth and tokenLife: extends alone changes nothing",
		extends + "faults: []\nauth: []\n": "state: is missing, and so are faults, auth and tokenLife",
		extends + "check: { id: x, outcome: fail, subject: { a: b } }\n":   "state: is missing, and so are",
		extends + "auth: [{ token: a, permissions: { members: none } }]\n": "",
		extends + "tokenLife: 5s\n":                                        "",
		extends + faults + "state:\n":                                      "state: must not be null",
		extends + clock + "state: {}\n":                                    "clock: belongs in the scenario that this one extends",
	} {
		s, err := ParseScenario("x.yaml", []byte(head+text))
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", text, err, want)
		}
		if err != nil {
			continue
		}
		data, err := JSON(s) // as a seed goes to an emulator
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseScenario("x.json", data); err != nil {
			t.Errorf("%q is not read again: %v", text, err)
		}
	}
	var schema struct {
		Required []string `json:"required"`
		AllOf    []struct {
			AnyOf []struct {
				Required []string `json:"required"`
				AnyOf    []any    `json:"anyOf"`
			} `json:"anyOf"`
		} `json:"allOf"`
	}
	if err := json.Unmarshal(Schemas()["scenario.schema.json"], &schema); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(schema); got != "{[apiVersion kind metadata] [{[{[state] []} {[extends] [map[properties:map[faults:map[minItems:1]] required:[faults]] map[properties:map[auth:map[minItems:1]] required:[auth]] map[required:[tokenLife]]]}]}]}" {
		t.Errorf("the schema wants %s", got)
	}
}

func TestSchemasAreUpToDate(t *testing.T) {
	want := Schemas()
	files, err := os.ReadDir("schemas")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if _, ok := want[f.Name()]; !ok {
			t.Errorf("schemas/%s belongs to no format: run go generate ./contract", f.Name())
		}
	}
	for name, data := range want {
		got, err := os.ReadFile(filepath.Join("schemas", name))
		if err != nil || !bytes.Equal(got, data) {
			t.Errorf("schemas/%s differs from its type: run go generate ./contract (%v)", name, err)
		}
	}
}

func TestJSONKeepsMarkup(t *testing.T) {
	got, err := JSON(map[string]string{"a": "<b> & c"})
	if want := "{\n  \"a\": \"<b> & c\"\n}\n"; err != nil || string(got) != want {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestPolicyPackage(t *testing.T) {
	for want, check := range map[string]Check{
		"compliance_framework.example_check": {ID: "example_check"},
		"compliance_framework.older_name":    {ID: "example_check", Package: "compliance_framework.older_name"},
	} {
		if got := check.PolicyPackage(); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

// What a scenario of a check can expect, beside an outcome of the policy.
func TestWhatACheckExpects(t *testing.T) {
	const head = "apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: x, description: x }\nextends: baseline\nstate: {}\n"
	const at = `, at: "2026-01-16T09:00:00Z"`
	for check, want := range map[string]string{
		"outcome: skip":                    "",
		"outcome: skip" + at:               "",
		"outcome: not-sent":                "",
		"outcome: not-sent, agent: fails":  "",
		"outcome: fail, agent: fails" + at: "",
		"outcome: not-sent" + at:           "check.at: does not go with the outcome not-sent",
		"outcome: skipped":                 "check.outcome: must be pass or fail or skip or not-sent",
		"outcome: pass, agent: crashes":    "check.agent: must be fails",
	} {
		_, err := ParseScenario("x.yaml", []byte(head+"check: { id: a, subject: { b: c }, "+check+" }\n"))
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", check, err, want)
		}
	}
}
