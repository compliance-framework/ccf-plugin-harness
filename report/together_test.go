package report

import (
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
)

func TestTogether(t *testing.T) {
	op := func(name string, ok int, missing []string, unasked ...string) contract.OperationCoverage {
		return contract.OperationCoverage{Op: name, Use: contract.UseRead, OK: ok, Statuses: []int{}, FieldsMissing: append([]string{}, missing...), NextUnasked: unasked}
	}
	run := func(ops ...contract.OperationCoverage) contract.CoverageReport {
		use := contract.UseCoverage{Scoped: len(ops), Missing: []string{}}
		for _, o := range ops {
			if o.OK == 0 || len(o.FieldsMissing) > 0 {
				use.Missing = append(use.Missing, o.Op)
			}
		}
		use.Exercised = use.Scoped - len(use.Missing)
		none := contract.UseCoverage{Missing: []string{}}
		return contract.CoverageReport{Read: use, Auth: none, Seed: none, Operations: ops}
	}
	for name, tc := range map[string]struct {
		runs []contract.CoverageReport
		want []string // a part of each reason
	}{
		"nothing ran":             {nil, nil},
		"one has all":             {[]contract.CoverageReport{run(op("a", 1, nil), op("b", 1, nil))}, nil},
		"each has a part":         {[]contract.CoverageReport{run(op("a", 1, nil), op("b", 0, nil)), run(op("a", 0, nil), op("b", 1, nil))}, nil},
		"nobody has one":          {[]contract.CoverageReport{run(op("a", 1, nil), op("b", 0, nil)), run(op("a", 0, nil), op("b", 0, nil))}, []string{"coverage: b, with use: read, was exercised by no run"}},
		"fields in parts":         {[]contract.CoverageReport{run(op("a", 1, []string{"x"})), run(op("a", 1, []string{"y"}))}, nil},
		"a field in none":         {[]contract.CoverageReport{run(op("a", 1, []string{"x", "y"})), run(op("a", 1, []string{"y"})), run(op("a", 0, []string{"z"}))}, []string{"coverage: a, with use: read: no right answer of any run had y,"}},
		"a list that did not end": {[]contract.CoverageReport{run(op("a", 1, nil)), run(op("a", 1, nil, "a"))}, []string{"there is a next page of a, and no call of the run asked for it: "}},
	} {
		t.Run(name, func(t *testing.T) {
			var dirs []string
			for _, r := range tc.runs {
				dir := t.TempDir()
				data, err := contract.JSON(r)
				if err != nil {
					t.Fatal(err)
				}
				if err := files.Write(dir, contract.CoverageFile, data, 0o600); err != nil {
					t.Fatal(err)
				}
				dirs = append(dirs, dir)
			}
			for _, coverage := range []string{"read", "none"} {
				g, err := NewGate("bar", coverage)
				if err != nil {
					t.Fatal(err)
				}
				got, err := g.Together(dirs)
				if err != nil {
					t.Fatal(err)
				}
				want := tc.want
				if coverage == "none" {
					want = nil
				}
				if len(got) != len(want) {
					t.Fatalf("%s: got %q, want %q", coverage, got, want)
				}
				for i := range want {
					if !strings.Contains(got[i], want[i]) {
						t.Errorf("%s: got %q, want %q in it", coverage, got[i], want[i])
					}
				}
			}
		})
	}
	g, err := NewGate("bar", "read")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Together([]string{t.TempDir()}); err == nil {
		t.Error("a run without its report is taken")
	}
}
