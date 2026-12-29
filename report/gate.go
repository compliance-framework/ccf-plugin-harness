package report

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
)

// Gate says which results fail a run.
type Gate struct {
	name     string
	bar      bool
	verdicts []contract.Verdict
	kinds    []string
	coverage []contract.Use // the uses of which every operation has to be exercised
}

// NewGate reads --fail-on and --coverage. failOn is bar, none, or a list of verdicts and kinds of
// finding. coverage is read, all or none. Whatever they say, a foreign credential and an escape fail.
func NewGate(failOn, coverage string) (*Gate, error) {
	g := &Gate{name: failOn}
	switch failOn {
	case "bar":
		g.bar = true
	case "none":
	default:
		for word := range strings.SplitSeq(failOn, ",") {
			word = strings.TrimSpace(word)
			switch {
			case slices.Contains(contract.FailingVerdicts(), contract.Verdict(word)):
				g.verdicts = append(g.verdicts, contract.Verdict(word))
			case slices.Contains(contract.FindingKinds(), word) || contract.AlwaysFails(word):
				g.kinds = append(g.kinds, word)
			default:
				return nil, fmt.Errorf("%q is no verdict and no kind of finding; --fail-on takes bar, none, or a list of them", word)
			}
		}
	}
	switch coverage {
	case "none":
	case "read":
		g.coverage = []contract.Use{contract.UseRead}
	case "all":
		g.coverage = contract.Uses()
	default:
		return nil, fmt.Errorf("%q is no coverage; --coverage takes read, all or none", coverage)
	}
	return g, nil
}

// Name is the gate as --fail-on had it.
func (g *Gate) Name() string { return g.name }

func (g *Gate) failsVerdict(v contract.Verdict) bool {
	if g.bar {
		return slices.Contains(contract.TheBar().Verdicts.Fail, v)
	}
	return slices.Contains(g.verdicts, v)
}

// Result is what a gate says of a run.
type Result struct {
	Reasons   []string // why it failed
	NotJudged []string // why it could not be judged; a run that has one did not pass and did not fail
	Summary   string   // how much there was to judge, in one line
}

// Judge reads the reports of a run in a folder.
func (g *Gate) Judge(dir string) (*Result, error) {
	gaps, err := read(dir, contract.GapReportFile, contract.ParseGapReport)
	if err != nil {
		return nil, err
	}
	violations, err := read(dir, contract.ViolationsFile, contract.ParseViolationReport)
	if err != nil {
		return nil, err
	}
	coverage, err := read(dir, contract.CoverageFile, contract.ParseCoverageReport)
	if err != nil {
		return nil, err
	}
	state, err := read(dir, contract.StateFile, contract.ParseRunState)
	if err != nil {
		return nil, err
	}
	out := &Result{}
	if !state.Complete {
		out.NotJudged = append(out.NotJudged, "the run did not end by itself, so its reports are not complete")
	}
	found, err := recount(filepath.Join(dir, contract.TranscriptFile))
	if err != nil {
		return nil, err
	}
	if err := found.agrees(state, gaps, violations, coverage); err != nil && state.Complete {
		return nil, fmt.Errorf("%s: the reports are not of one run: %w", dir, err)
	}
	for _, e := range found.errorOrder {
		if e == contract.ClientGone {
			continue
		}
		out.NotJudged = append(out.NotJudged, fmt.Sprintf("%s, %s", e, times(found.errors[e])))
	}
	out.Summary = found.summary(violations)
	fail := func(format string, args ...any) { out.Reasons = append(out.Reasons, fmt.Sprintf(format, args...)) }
	for _, e := range gaps.Gaps {
		if g.failsVerdict(e.Verdict) {
			what := e.Op
			if what == "" {
				what = strings.TrimSpace(e.Sample.Method + " " + e.Sample.Host + e.Sample.Path)
			}
			if len(e.Fields) > 0 {
				what += " (" + strings.Join(e.Fields, ", ") + ")"
			}
			fail("%s: %s, %s", e.Verdict, what, times(e.Count))
		}
	}
	count := func(v contract.Violation) {
		fail("%s: %s: %s at %s: %s, %s, first in record %d", v.Verdict, v.Op, v.Kind, v.At, v.Rule, times(v.Count), v.SampleSeq)
	}
	for _, v := range violations.Violations {
		if contract.AlwaysFails(v.Kind) || g.failsVerdict(v.Verdict) || slices.Contains(g.kinds, v.Kind) {
			count(v)
		}
	}
	for _, v := range violations.Recorded {
		if slices.Contains(g.kinds, v.Kind) {
			count(v)
		}
	}
	for _, e := range violations.Escapes {
		fail("%s: %s, %s: the call did not come in through the configured endpoint", contract.RunEscape, e.Host, times(e.Count))
	}
	for _, use := range g.coverage {
		for _, op := range coverage.Of(use).Missing {
			fail("coverage: %s, with use: %s, was never exercised: no exchange with the verdict ok and a status below 400", op, use)
		}
	}
	return out, nil
}

func times(n int) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprintf("%d times", n)
}

func read[T any](dir, name string, parse func(string, []byte) (*T, error)) (*T, error) {
	data, err := files.Read(os.DirFS(dir), name)
	if err != nil {
		return nil, fmt.Errorf("%s has no report of a run: %w", dir, err)
	}
	return parse(name, data)
}
