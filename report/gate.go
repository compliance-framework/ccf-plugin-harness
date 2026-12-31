package report

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
	refused  []string       // the operations of which somebody said that the client ends without an answer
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

// ExpectRefused says that a run is about a client which gets no answer from some operations in the end: with a bad
// credential, or with the errors of GraphQL. Everything else is judged as ever.
func (g *Gate) ExpectRefused(operations ...string) { g.refused = append(g.refused, operations...) }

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
	Causes    []Cause  // the same, for a program: one for each of Reasons
	NotJudged []string // why it could not be judged; a run that has one did not pass and did not fail
	Summary   string   // how much there was to judge, in one line
	Notes     []string // what the specification declares and nobody saw
}

// Forgive takes away the causes with a word, and gives their texts.
func (r *Result) Forgive(word string) (out []string) {
	var causes []Cause
	var reasons []string
	for i, c := range r.Causes {
		if c.Word == word {
			out = append(out, c.Text)
			continue
		}
		causes, reasons = append(causes, c), append(reasons, r.Reasons[i])
	}
	r.Causes, r.Reasons = causes, reasons
	return out
}

// Cause is a reason of a gate by its parts.
type Cause struct {
	Word    string           // verdict, escape, token, credential, errors, not-exercised or next-page
	Op      string           // the operation; empty when no operation has the call, and for an escape
	Verdict contract.Verdict // for verdict
	Kind    string           // for verdict: the finding's, if there is one
	Host    string           // for escape
	Seq     int              // the first record of it, when there is one
	Text    string           // the reason as a person reads it
}

// The words of a Cause.
const (
	ByVerdict      = "verdict"
	ByEscape       = "escape"
	ByToken        = "token"
	ByCredential   = "credential"
	ByErrors       = "errors"
	ByNotExercised = "not-exercised"
	ByNextPage     = "next-page"
)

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
		if e == contract.ClientGone || e == contract.DisconnectPlanned {
			continue
		}
		if e == contract.EmulatorFailed {
			for _, f := range found.failed {
				out.NotJudged = append(out.NotJudged, fmt.Sprintf("%s: %s: %s, %s, first in record %d. The emulator's own log has the rest, and at --log-level debug what the handler said", e, cmp.Or(f.op, "an unknown operation"), cmp.Or(f.why, "it does not say where"), times(f.times), f.first))
			}
			continue
		}
		out.NotJudged = append(out.NotJudged, fmt.Sprintf("%s, %s", e, times(found.errors[e])))
	}
	out.Summary, out.Notes = found.summary(violations), slices.Concat(neverHit(coverage), unasked(coverage, g.coverage), unanswered(coverage), defaults(coverage), unsure(coverage), found.emptyNotes(coverage), found.tokenNotes(coverage))
	fail := func(c Cause, format string, args ...any) {
		c.Text = fmt.Sprintf(format, args...)
		out.Reasons, out.Causes = append(out.Reasons, c.Text), append(out.Causes, c)
	}
	for _, e := range gaps.Gaps {
		if g.failsVerdict(e.Verdict) {
			what := e.Op
			if what == "" {
				what = strings.TrimSpace(e.Sample.Method + " " + e.Sample.Host + e.Sample.Path)
			}
			if len(e.Fields) > 0 {
				what += " (" + strings.Join(e.Fields, ", ") + ")"
			}
			how := times(e.Count)
			if e.Hint != "" {
				how += ": " + e.Hint
			}
			fail(Cause{Word: ByVerdict, Op: e.Op, Verdict: e.Verdict, Seq: e.SampleSeq}, "%s: %s, %s", e.Verdict, what, how)
		}
	}
	count := func(v contract.Violation) {
		fail(Cause{Word: ByVerdict, Op: v.Op, Verdict: v.Verdict, Kind: v.Kind, Seq: v.SampleSeq}, "%s: %s: %s at %s: %s, %s, first in record %d", v.Verdict, cmp.Or(v.Op, "a call that no operation has"), v.Kind, v.At, v.Rule, times(v.Count), v.SampleSeq)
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
		why := "the call did not come in through the configured endpoint"
		if e.Hint != "" {
			why += "; " + e.Hint
		}
		fail(Cause{Word: ByEscape, Host: e.Host}, "%s: %s, %s: %s", contract.RunEscape, e.Host, times(e.Count), why)
	}
	if g.name != "none" {
		for _, c := range g.signedOut(found, coverage) {
			fail(c, "%s", c.Text)
		}
	}
	for _, use := range g.coverage {
		for _, op := range coverage.Of(use).Missing {
			i := slices.IndexFunc(coverage.Operations, func(o contract.OperationCoverage) bool { return o.Op == op })
			if i >= 0 && coverage.Operations[i].OK > 0 {
				fail(Cause{Word: ByNotExercised, Op: op}, "coverage: %s, with use: %s: no right answer had %s, which the scope lists", op, use, strings.Join(coverage.Operations[i].FieldsMissing, ", "))
				continue
			}
			what := "no exchange with the verdict ok and a status below 400"
			if contract.IsGraphQL(op) {
				what = "no right answer without errors that is not null"
			}
			fail(Cause{Word: ByNotExercised, Op: op}, "coverage: %s, with use: %s, was never exercised: %s", op, use, what)
		}
		for _, o := range coverage.Operations {
			for _, list := range o.NextUnasked {
				of := ""
				if list != o.Op {
					of = " of " + list
				}
				if o.Use == use && o.StopsEarly == "" {
					fail(Cause{Word: ByNextPage, Op: o.Op}, "coverage: %s, with use: %s: an answer said that there is a next page%s, and no call of the run asked for it", o.Op, use, of)
				}
			}
		}
	}
	return out, nil
}

// signedOut finds a client that ended without a good credential. By an exchange alone that is nobody's fault: a vendor
// refuses a wrong secret, a key in the place of another, and a token that has run out. But a client that swallows it calls
// nothing more, and such a run is no proof of anything.
//
// GraphQL tells of every error with the status 200, so that a client which looks at the status alone takes each of them
// for an answer. There the last answer of an operation may have none at all.
func (g *Gate) signedOut(found *tally, coverage *contract.CoverageReport) []Cause {
	var out []Cause
	exchanges := slices.ContainsFunc(coverage.Operations, func(o contract.OperationCoverage) bool { return o.Use == contract.UseAuth })
	for _, o := range coverage.Operations {
		last := found.lastOf(o.Op, coverage)
		add := func(word, format string, args ...any) {
			out = append(out, Cause{Word: word, Op: o.Op, Seq: last.Seq, Text: word + ": " + fmt.Sprintf(format, args...)})
		}
		switch {
		case last == nil || slices.Contains(g.refused, o.Op):
		case o.Use == contract.UseAuth && last.Response == nil && last.Error == "": // the proxy did not send it on
			add(ByToken, "the last call of %s was refused (%s, record %d), so the client went on without a token, or not at all", o.Op, last.Verdict, last.Seq)
		case o.Use == contract.UseAuth && last.Response == nil:
			add(ByToken, "the last call of %s had no answer (%s, record %d), so the client went on without a token, or not at all", o.Op, last.Error, last.Seq)
		case o.Use == contract.UseAuth && last.Response.Status >= 400:
			add(ByToken, "the last call of %s was refused (status %d, record %d), so the client went on without a token, or not at all", o.Op, last.Response.Status, last.Seq)
		case o.Use != contract.UseAuth && last.Response != nil && last.Response.Errors > 0 && !last.Response.Fault && last.Verdict == contract.OK:
			add(ByErrors, "the last answer of %s had %s with the status 200 (record %d): a client that looks at the status or at the data alone goes on with nothing", o.Op, some(last.Response.Errors, "error"), last.Seq)
		case o.Use == contract.UseAuth || last.Response == nil || last.Response.Status != 401 || last.Response.Fault:
		case exchanges:
			add(ByToken, "the last call of %s was refused (status 401, record %d): its token had run out, or it had none that is good", o.Op, last.Seq)
		default:
			add(ByCredential, "the last call of %s was refused (status 401, record %d): the client had no good credential. A key or a user that stands in the place of another gives this too", o.Op, last.Seq)
		}
	}
	return out
}

// neverHit has a note for each fault of the scenario that hit no call, as its author wrote it.
func neverHit(c *contract.CoverageReport) (out []string) {
	for _, f := range c.NeverHit {
		text := "a fault that never hit: " + f.Kind
		if f.Status != 0 {
			text += " " + strconv.Itoa(f.Status)
		}
		if f.Code != "" {
			text += " " + f.Code
		}
		text += " for " + f.Op
		var where []string
		for _, name := range slices.Sorted(maps.Keys(f.Where)) {
			value := fmt.Sprint(f.Where[name])
			if quoted := strconv.Quote(value); value == "" || quoted != `"`+value+`"` {
				value = quoted
			}
			where = append(where, name+" is "+value)
		}
		if last := len(where) - 1; last > 0 {
			where = []string{strings.Join(where[:last], ", ") + " and " + where[last]}
		}
		if where != nil {
			text += ", where " + where[0]
		}
		if f.After > 0 {
			text += fmt.Sprintf(", after %d call%s", f.After, map[bool]string{false: "s"}[f.After == 1])
		}
		out = append(out, text)
	}
	return out
}

// stops says of an operation whose lists the plugin need not read to their end what it did in this run.
func stops(o contract.OperationCoverage) []string {
	var lists []string
	for _, list := range o.NextUnasked {
		if list != o.Op {
			lists = append(lists, list)
		}
	}
	switch {
	case len(lists) > 0:
		return []string{fmt.Sprintf("%s (%s): a list was not read to its end, and the plan says why: %s", o.Op, strings.Join(lists, ", "), o.StopsEarly)}
	case len(o.NextUnasked) > 0:
		return []string{fmt.Sprintf("%s: a list was not read to its end, and the plan says why: %s", o.Op, o.StopsEarly)}
	case HadPages(&o):
		return []string{NotNeeded(o.Op)}
	}
	return nil
}

// HadPages tells whether a right answer to an operation said that there is a next page.
func HadPages(o *contract.OperationCoverage) bool {
	return o.PagesFollowed > 0 || slices.ContainsFunc(o.Lists, func(l contract.ListsRead) bool { return l.Paged > 0 })
}

// NotNeeded is the note on an operation of which every list was read to its end, while the plan says that this does not happen.
func NotNeeded(op string) string {
	return op + ": every list with a next page was read to its end, so stopsEarly in the plan was not needed here. Leave it out when that is always so: with it nobody sees a client that has forgotten the next page"
}

// unasked names in one note the lists that have a next page for which no call of the run asked, and in another the operations
// of which nobody knows whether they have one. held are the uses for which the gate fails over such a page: for any other the
// note says how to have it do so.
func unasked(c *contract.CoverageReport, held []contract.Use) []string {
	var out, early, notes, untold []string
	hint := ""
	for _, o := range c.Operations {
		if o.NextUntold {
			untold = append(untold, o.Op)
		}
		if o.StopsEarly != "" {
			early = append(early, stops(o)...)
			continue
		}
		if len(o.NextUnasked) > 0 && !slices.Contains(held, o.Use) {
			if o.Use == contract.UseRead {
				hint = "read"
			}
			hint = cmp.Or(hint, "all")
		}
		for _, list := range o.NextUnasked {
			if list == o.Op {
				out = append(out, o.Op)
			} else {
				out = append(out, o.Op+" ("+list+")")
			}
		}
	}
	if out != nil {
		if hint != "" {
			hint = ". For harness run and harness report gate, --coverage " + hint + " makes this a failure"
		}
		notes = append(notes, "a next page that no call asked for: "+shortened(out)+". An answer said that there is more, so the client goes on with a part of the list, unless that is all it wants"+hint)
	}
	notes = append(notes, early...)
	if untold != nil {
		notes = append(notes, "nobody looked for a next page: "+shortened(untold)+". No call asked for one, and no answer said whether there is one where the harness looks. For REST next under pages in "+contract.ConfigFile+" says where an answer has it, and a query of GraphQL has to ask for hasNextPage")
	}
	return notes
}

// maxShown is how many fields of an operation a note names. Those that the plan reads are always named.
const maxShown = 20

// unanswered names, for each operation that was exercised, the declared fields that no answer had.
func unanswered(c *contract.CoverageReport) []string {
	var out, read, untold []string
	for _, o := range c.Operations {
		if o.OK > 0 && o.Untold {
			untold = append(untold, o.Op)
		}
		if o.OK == 0 || len(o.Unanswered) == 0 {
			continue
		}
		var others []string
		for _, at := range o.Unanswered {
			if !slices.Contains(o.Read, at) {
				others = append(others, at)
			}
		}
		if gone := slices.DeleteFunc(slices.Clone(o.Read), func(at string) bool { return isBelow(at, o.Defaults) }); len(gone) > 0 {
			read = append(read, o.Op+": the plan reads "+strings.Join(gone, ", ")+", and no answer had it")
		}
		if len(others) == 0 {
			continue
		}
		out = append(out, o.Op+": declared, and in no answer: "+shortened(others))
	}
	out = append(read, out...) // these first: a policy decides by them
	lack := func(graph bool) bool {
		return slices.ContainsFunc(c.Operations, func(o contract.OperationCoverage) bool {
			return o.OK > 0 && len(o.Unanswered) > 0 && contract.IsGraphQL(o.Op) == graph
		})
	}
	if lack(true) {
		out = append(out, "an answer of GraphQL has only what the query asks for: no query asked for what the plan reads there, or it was null in every answer")
	}
	if lack(false) {
		out = append(out, "a vendor can leave such a field out, and an emulator can forget it. The emulator's conformance suite tells which, and finds a filter that is ignored")
	}
	if len(untold) > 0 {
		out = append(out, strings.Join(untold, ", ")+": the specification declares no field of what comes back, so nothing tells what was missing there")
	}
	return out
}

func some(n int, what string) string {
	if n == 1 {
		return "one " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// shortened lists places, but not all of many.
func shortened(places []string) string {
	shown := min(len(places), maxShown)
	out := strings.Join(places[:shown], ", ")
	if more := len(places) - shown; more > 0 {
		out += fmt.Sprintf(" and %d more in %s", more, contract.CoverageFile)
	}
	return out
}

// defaults names, for each operation that was exercised, the fields that had their default value in every answer.
func defaults(c *contract.CoverageReport) []string {
	var out, read []string
	for _, o := range c.Operations {
		const always = "false, 0 or empty in every answer: "
		if same := slices.DeleteFunc(slices.Clone(o.Read), func(at string) bool { return !isBelow(at, o.Defaults) }); len(same) > 0 {
			read = append(read, o.Op+": the plan reads what was "+always+strings.Join(same, ", "))
		}
		if others := slices.DeleteFunc(slices.Clone(o.Defaults), func(at string) bool { return slices.Contains(o.Read, at) }); len(others) > 0 {
			out = append(out, o.Op+": "+always+shortened(others))
		}
	}
	if out = append(read, out...); len(out) > 0 {
		out = append(out, "protobuf does not send such a value, so nothing tells it from a field that the emulator forgot. A scenario with another value for each of them does")
	}
	return out
}

// unsure names, for each operation that was exercised, the fields that its requests have to have and that one can have
// forgotten.
func unsure(c *contract.CoverageReport) []string {
	var out []string
	for _, o := range c.Operations {
		if len(o.Unsure) > 0 {
			out = append(out, o.Op+": required, and sent as 0 or false, or not at all: "+shortened(o.Unsure))
		}
	}
	if len(out) > 0 {
		out = append(out, "protobuf sends neither, so nothing tells whether the client forgot them")
	}
	return out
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
