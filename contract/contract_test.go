package contract

import (
	"bytes"
	"errors"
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
