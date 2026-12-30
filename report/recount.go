package report

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// tally is what the transcript says of a run. The other reports have to say the same: they are written
// one after another, and a folder can be put together from two runs.
type tally struct {
	exchanges  int
	errors     map[string]int // exchanges without a verdict, by their error
	errorOrder []string
	tokens     map[string]tokens           // by operation; they are tokens where its use is auth
	failed     []failure                   // of the emulator itself, one for each operation and line
	gaps       map[string]int              // by verdict and operation
	findings   map[string]int              // that count as violations, by kind and operation
	operations map[string]int              // judged exchanges
	good       map[string]int              // those with the verdict ok and a status below 400
	last       map[string]*contract.Record // by operation, the last exchange that no conformance case made
}

// recount reads the transcript.
func recount(name string) (*tally, error) {
	t := &tally{errors: map[string]int{}, tokens: map[string]tokens{}, gaps: map[string]int{}, findings: map[string]int{}, operations: map[string]int{}, good: map[string]int{}, last: map[string]*contract.Record{}}
	return t, eachRecord(name, func(r *contract.Record) error {
		t.exchanges++
		if (r.Error == "") != (r.Verdict != "") {
			return fmt.Errorf("record %d: must have a verdict or an error", t.exchanges)
		}
		t.add(r)
		return nil
	})
}

// Records reads the transcript of a run.
func Records(dir string) ([]*contract.Record, error) {
	var out []*contract.Record
	err := eachRecord(filepath.Join(dir, contract.TranscriptFile), func(r *contract.Record) error {
		out = append(out, r)
		return nil
	})
	return out, err
}

func eachRecord(name string, do func(*contract.Record) error) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	for lines, n := bufio.NewReader(f), 1; ; n++ {
		line, err := lines.ReadBytes('\n')
		if errors.Is(err, io.EOF) && len(bytes.TrimSpace(line)) == 0 {
			return nil
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		r, err := contract.ParseRecord(fmt.Sprintf("record %d.json", n), line)
		if err != nil {
			return err
		}
		if err := do(r); err != nil {
			return err
		}
	}
}

// failure is what is wrong with an emulator that says so.
type failure struct {
	op, why      string
	times, first int
}

// tokens are those that an operation gave, and how many seconds they were good for; 0 when nobody says.
type tokens struct{ count, shortest, longest int }

// tokenNotes tells of a client that asks for a token more than once. That is no mistake by itself: they expire.
func (t *tally) tokenNotes(c *contract.CoverageReport) (out []string) {
	uses := map[string]contract.Use{}
	for _, o := range c.Operations {
		uses[o.Op] = o.Use
	}
	calls := 0
	for op, n := range t.operations { // one of GraphQL can be of several operations, and is one call
		if use, scoped := uses[operationsOf(op, c.Operations)[0]]; scoped && use != contract.UseAuth {
			calls += n
		}
	}
	for _, o := range c.Operations {
		got := t.tokens[o.Op]
		if o.Use != contract.UseAuth || got.count < 2 {
			continue
		}
		note := fmt.Sprintf("%s: %d tokens for %d calls", o.Op, got.count, calls)
		if got.shortest > 0 && got.shortest == got.longest {
			note += fmt.Sprintf(", and each was good for %d s", got.longest)
		} else if got.shortest > 0 {
			note += fmt.Sprintf(", and they were good for %d s to %d s", got.shortest, got.longest)
		}
		out = append(out, note+". A client can keep a token until it expires, and a vendor can limit how many it gives")
	}
	return out
}

func (t *tally) add(r *contract.Record) {
	if r.Error == contract.EmulatorFailed {
		same := func(f failure) bool { return f.op == r.Op && f.why == r.Failed }
		if i := slices.IndexFunc(t.failed, same); i >= 0 {
			t.failed[i].times++
		} else {
			t.failed = append(t.failed, failure{op: r.Op, why: r.Failed, times: 1, first: r.Seq})
		}
	}
	if r.Case == "" {
		t.last[r.Op] = r
	}
	if r.Error != "" {
		if t.errors[r.Error] == 0 {
			t.errorOrder = append(t.errorOrder, r.Error)
		}
		t.errors[r.Error]++
	} else {
		t.operations[r.Op]++
	}
	if r.Verdict == contract.OK && r.Response != nil && r.Response.Status < 400 {
		t.good[r.Op]++
	}
	if r.Verdict == contract.OK && r.Response != nil && r.Response.Status/100 == 2 {
		got := t.tokens[r.Op]
		if got.count++; got.count == 1 || r.GoodFor < got.shortest {
			got.shortest = r.GoodFor
		}
		got.longest = max(got.longest, r.GoodFor)
		t.tokens[r.Op] = got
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

// judged counts the judged exchanges of each operation of the scope.
func (t *tally) judged(c *contract.CoverageReport) map[string]int {
	out := map[string]int{}
	for op, n := range t.operations {
		for _, id := range operationsOf(op, c.Operations) {
			out[id] += n
		}
	}
	return out
}

// lastOf is the last exchange of an operation that no conformance case made.
func (t *tally) lastOf(op string, c *contract.CoverageReport) (last *contract.Record) {
	for joined, r := range t.last {
		if slices.Contains(operationsOf(joined, c.Operations), op) && (last == nil || r.Seq > last.Seq) {
			last = r
		}
	}
	return last
}

// emptyNotes tells of answers with the status 200 that had nothing in them for the client: with errors, or with a null
// in the place of what was asked for. Only GraphQL has them.
func (t *tally) emptyNotes(c *contract.CoverageReport) (out []string) {
	good := map[string]int{}
	for op, n := range t.good {
		for _, id := range operationsOf(op, c.Operations) {
			good[id] += n
		}
	}
	for _, o := range c.Operations {
		if n := good[o.Op] - o.OK; n > 0 {
			out = append(out, fmt.Sprintf("%s: %d of %d answers with the status 200 had errors, or a null in the place of what was asked for. GraphQL tells it in the body alone: a client that does not look there goes on with nothing", o.Op, n, good[o.Op]))
		}
	}
	return out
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
	judged := t.judged(coverage)
	for _, o := range coverage.Operations {
		if o.OK+o.Other != judged[o.Op] {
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
