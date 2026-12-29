package report

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// tally is what the transcript says of a run. The other reports have to say the same: they are written
// one after another, and a folder can be put together from two runs.
type tally struct {
	exchanges  int
	errors     map[string]int // exchanges without a verdict, by their error
	errorOrder []string
	gaps       map[string]int // by verdict and operation
	findings   map[string]int // that count as violations, by kind and operation
	operations map[string]int // judged exchanges
}

// recount reads the transcript.
func recount(name string) (*tally, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	t := &tally{errors: map[string]int{}, gaps: map[string]int{}, findings: map[string]int{}, operations: map[string]int{}}
	for lines := bufio.NewReader(f); ; {
		line, err := lines.ReadBytes('\n')
		if errors.Is(err, io.EOF) && len(bytes.TrimSpace(line)) == 0 {
			return t, nil
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		t.exchanges++
		r, err := contract.ParseRecord(fmt.Sprintf("record %d.json", t.exchanges), line)
		if err != nil {
			return nil, err
		}
		if (r.Error == "") != (r.Verdict != "") {
			return nil, fmt.Errorf("record %d: must have a verdict or an error", t.exchanges)
		}
		t.add(r)
	}
}

func (t *tally) add(r *contract.Record) {
	if r.Error != "" {
		if t.errors[r.Error] == 0 {
			t.errorOrder = append(t.errorOrder, r.Error)
		}
		t.errors[r.Error]++
	} else {
		t.operations[r.Op]++
	}
	if isGap(r.Verdict) {
		t.gaps[string(r.Verdict)+" "+r.Op]++
	}
	for _, f := range r.Findings {
		if counts(r, f) {
			t.findings[f.Kind+" "+r.Op]++
		}
	}
}

// summary counts what a reader has to know of, also when nothing failed.
func (t *tally) summary(v *contract.ViolationReport) string {
	escapes := 0
	for _, e := range v.Escapes {
		escapes += e.Count
	}
	out := fmt.Sprintf("%d exchanges, and %d connections that missed the endpoint", t.exchanges, escapes)
	if gone := t.errors[contract.ClientGone]; gone > 0 {
		out += fmt.Sprintf("; %d of the exchanges ended as %s: the client gave up before the emulator answered", gone, contract.ClientGone)
	}
	return out
}

// agrees compares the reports with the transcript. A call that ended in the trap is in no transcript, so
// there can be more unknown operations than it has.
func (t *tally) agrees(state *contract.RunState, gaps *contract.GapReport, violations *contract.ViolationReport, coverage *contract.CoverageReport) error {
	differs := func(name string) error { return fmt.Errorf("%s does not agree with %s", name, contract.TranscriptFile) }
	escapes := 0
	for _, e := range violations.Escapes {
		escapes += e.Count
	}
	if state.Exchanges != t.exchanges || state.Escapes != escapes {
		return differs(contract.StateFile)
	}
	have := map[string]int{}
	for _, g := range gaps.Gaps {
		have[string(g.Verdict)+" "+g.Op] += g.Count
	}
	unknown := string(contract.UnknownOperation) + " "
	if more := have[unknown] - t.gaps[unknown]; more > 0 && more <= escapes {
		have[unknown] = t.gaps[unknown]
	}
	if !same(have, t.gaps) {
		return differs(contract.GapReportFile)
	}
	have = map[string]int{}
	for _, list := range [][]contract.Violation{violations.Violations, violations.Recorded} {
		for _, v := range list {
			have[v.Kind+" "+v.Op] += v.Count
		}
	}
	if !same(have, t.findings) {
		return differs(contract.ViolationsFile)
	}
	for _, o := range coverage.Operations {
		if o.OK+o.Other != t.operations[o.Op] {
			return differs(contract.CoverageFile)
		}
	}
	return nil
}

func same(x, y map[string]int) bool {
	for _, m := range []map[string]int{x, y} {
		for key := range m {
			if x[key] != y[key] {
				return false
			}
		}
	}
	return true
}
