// Package report writes what happened in a run and judges it. Nothing it writes holds a credential, and
// it names no owner of a fault.
package report

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/google"
)

// Exchange is one request with its answer, as the proxy saw them.
type Exchange struct {
	Time     time.Time
	Duration time.Duration
	Mode     string
	Case     string
	Spec     string
	Host     string // the vendor's
	Match    codec.Match
	Verdict  contract.Verdict // empty when Error is set
	Request  *codec.Request
	Auth     contract.RecordedAuth
	Response *codec.Response // nil when there was none
	Findings []contract.Finding
	Has      []string // fields that a good answer has, of those that the specification declares
	Lacks    []string // and the others
	Untold   bool     // the specification declares no field of this answer
	Unset    []string // fields that have their default value, where nothing tells whether the emulator forgot them
	Set      []string // and those of their kind that have another one
	Unsure   []string // fields that the request has to have, where nothing tells whether the client sent them
	// Shown is what the answer shows, where the status alone does not tell it. nil: the status does.
	Shown  *codec.Shown
	More   bool // a good answer says that there is a page after it, where Shown does not tell it
	Silent bool // it does not say whether there is one
	Gap    *contract.Gap
	Hint   string // what a call that no operation has is likely to be
	Error  string
	Failed string       // what a broken emulator says of itself
	Seq    *int         // where Add writes the number of the record; nil: nowhere
	Names  codec.Namer  // what tells which names are the specification's; nil: nothing does
	Viewer codec.Viewer // what shows a body that is no JSON; nil: it is some
}

// Options say what a run is judged by.
type Options struct {
	Scope  *contract.Scope
	Config *contract.Config
	SignIn contract.SignIn
	// Reads has, by operation, the fields of its answer that the plan's policies read, when the plan is known.
	Reads  map[string][]string
	FailOn string // the gate, for the report
	// Planned tells that a finding is what a test case was made for. It is listed with what the bar only
	// records, and does not fail the run. nil: none is.
	Planned func(*contract.Record, contract.Finding) bool
	Level   Level
	// Keep gets each record with its values, whatever the level is, for a test that compares in memory. nil: nobody does.
	Keep func(*contract.Record)
	// Cases tells that the requests are those of a conformance suite. Anybody else can set its header too.
	Cases bool
}

// Writer writes the reports of one run. Its methods can be called at the same time.
type Writer struct {
	dir     string
	options Options
	secrets credentials
	auth    map[string]bool // the operations that give tokens

	mu         sync.Mutex
	transcript *os.File
	seq        int
	gaps       contract.GapReport
	violations contract.ViolationReport
	coverage   contract.CoverageReport
	escapes    int
	fields     map[string]*fields
	asked      map[string]bool            // the lists of which a call asked for a page after the first
	more       map[string]map[string]bool // by operation, those of which an answer said that there is one
	paged      map[string]bool            // the operations of which a call asked for a later page of any list
	silent     map[string]bool            // those with an answer that did not say whether there is one
	told       map[string]bool            // and those with one that did
}

// warningFile stands beside the reports of a run at debug, and says what they hold.
const warningFile = "NOT-FOR-SHARING.txt"

// Free tells whether a folder can take the reports of a run: it has none yet, so that two runs cannot mix, and no file of
// somebody else that has the name of one.
func Free(dir string) error {
	if _, err := os.Lstat(filepath.Join(dir, contract.TranscriptFile)); err == nil {
		return fmt.Errorf("%s has the reports of another run already", dir)
	}
	for _, name := range []string{warningFile, contract.GapReportFile, contract.ViolationsFile, contract.CoverageFile, contract.StateFile, contract.RunFile, contract.ConformanceFile} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return fmt.Errorf("%s has a %s already, and a run does not replace it: give a new folder with --out", dir, name)
		}
	}
	return nil
}

// New starts the reports in a folder that is free for them.
func New(dir string, o Options) (*Writer, error) {
	if err := Free(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, contract.TranscriptFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o644)
	if errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("%s has the reports of another run already", dir)
	}
	if err != nil {
		return nil, err
	}
	w := &Writer{dir: dir, transcript: f, options: o, fields: map[string]*fields{}, asked: map[string]bool{}, more: map[string]map[string]bool{}, paged: map[string]bool{}, silent: map[string]bool{}, told: map[string]bool{}, auth: map[string]bool{},
		secrets: credentials{headers: alwaysHidden(), params: map[string]bool{}}}
	for _, name := range append(o.SignIn.KeyNames(), o.SignIn.Named...) {
		if param, inQuery := contract.KeyParam(name); inQuery {
			w.secrets.params[param] = true
		} else {
			w.secrets.headers[http.CanonicalHeaderKey(name)] = true
		}
	}
	for _, op := range o.Scope.Operations {
		w.auth[op.ID] = op.Use == contract.UseAuth
	}
	w.gaps.Gaps = []contract.GapEntry{}
	w.violations = contract.ViolationReport{Violations: []contract.Violation{}, Recorded: []contract.Violation{}, Escapes: []contract.Escape{},
		Bar: contract.TheBar().Version, FailOn: o.FailOn}
	w.coverage.Operations = []contract.OperationCoverage{}
	for _, op := range o.Scope.Operations {
		w.coverage.Operations = append(w.coverage.Operations, contract.OperationCoverage{Op: op.ID, Use: op.Use, Statuses: []int{}, FieldsMissing: orEmpty(slices.Clone(op.Fields))})
	}
	w.count()
	if o.Level == Debug { // whoever started the run: go test does not show what a test says
		err = files.Write(dir, warningFile, []byte("This run was at the log level debug. The files beside this one hold bodies, query values, paths and headers as they were sent, and that is not for sharing.\n"), 0o644)
	}
	err = errors.Join(err, w.save(contract.StateFile, contract.RunState{}), w.save(contract.GapReportFile, w.gaps),
		w.save(contract.ViolationsFile, w.violations), w.save(contract.CoverageFile, w.coverage))
	if err != nil {
		return nil, errors.Join(err, w.Abandon())
	}
	return w, nil
}

// Close ends the reports and says that they are complete: every exchange and every escape is in them.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	err := w.transcript.Close()
	if err == nil {
		err = w.save(contract.StateFile, contract.RunState{Complete: true, Exchanges: w.seq, Escapes: w.escapes})
	}
	return err
}

// Abandon ends the reports of a run that did not take place, or not to its end. When nothing happened in
// it they go away, or else they stay and say that they are not complete.
func (w *Writer) Abandon() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	err := w.transcript.Close()
	if w.seq+w.escapes > 0 {
		return err
	}
	for _, name := range []string{warningFile, contract.TranscriptFile, contract.GapReportFile, contract.ViolationsFile, contract.CoverageFile, contract.StateFile} {
		if e := os.Remove(filepath.Join(w.dir, name)); e != nil && !errors.Is(e, fs.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}
	return err
}

// Stop ends the reports of a run that was cut short. They stay, and say that they are not complete.
func (w *Writer) Stop() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.transcript.Close()
}

// goodFor reads how long the token of an answer lasts. A lifetime is no secret.
func (w *Writer) goodFor(e Exchange) int {
	if e.Verdict != contract.OK || e.Response.Status/100 != 2 || !w.auth[e.Match.Op] {
		return 0
	}
	var token struct {
		ExpiresIn int `json:"expires_in"`
	}
	if json.Unmarshal(e.Response.Body, &token) != nil {
		return 0
	}
	return max(0, token.ExpiresIn)
}

// NeverHit puts the faults of the scenario that hit no call into the reports. It comes before Close.
func (w *Writer) NeverHit(list []contract.Fault) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.coverage.NeverHit = nil
	for _, f := range list {
		where := map[string]any{}
		for name, v := range f.Where {
			if text, isText := v.(string); isText {
				v = Mask(text)
			}
			where[name] = v
		}
		f.Where = where
		w.coverage.NeverHit = append(w.coverage.NeverHit, f)
	}
	return w.save(contract.CoverageFile, w.coverage)
}

func (w *Writer) save(name string, v any) error {
	data, err := contract.JSON(v)
	if err != nil {
		return err
	}
	return files.Write(w.dir, name, data, 0o644)
}

// Add appends an exchange to the transcript and brings the reports up to date.
func (w *Writer) Add(e Exchange) error {
	e, unread := e.seen()
	full := w.record(e)
	full.Request.Values.Body = cmp.Or(unread.request, full.Request.Values.Body)
	if full.Response != nil {
		full.Response.Values.Body = cmp.Or(unread.answer, full.Response.Values.Body)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	full.Seq = w.seq
	if e.Seq != nil {
		*e.Seq = w.seq
	}
	if w.options.Keep != nil {
		w.options.Keep(full)
	}
	planned := func(i int) bool { return w.options.Planned != nil && w.options.Planned(full, full.Findings[i]) }
	record := full
	if w.options.Level != Debug {
		record = byName(full, e)
	}
	line, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if _, err := w.transcript.Write(append(line, '\n')); err != nil {
		return err
	}
	if w.addGap(record, e.Hint) {
		err = w.save(contract.GapReportFile, w.gaps)
	}
	if w.addFindings(record, planned) {
		err = errors.Join(err, w.save(contract.ViolationsFile, w.violations))
	}
	turned := w.turn(record, e)
	if w.cover(record, e) || turned {
		err = errors.Join(err, w.save(contract.CoverageFile, w.coverage))
	}
	return err
}

// record is an exchange with its values, but for its credentials.
func (w *Writer) record(e Exchange) *contract.Record {
	secrets := w.secrets
	secrets.fields, secrets.unknown = w.auth[e.Match.Op], e.Match.Op == ""
	if e.Viewer != nil { // each API of Google takes a key in the query, whatever the plan or the specification says
		secrets.params = maps.Clone(secrets.params)
		secrets.params["key"] = true
	}
	where := e.Match.Path
	if e.Match.Op == "" {
		where = path(e.Request.Path) // or else nobody could add the operation
	}
	query := secrets.query(e.Request.RawQuery)
	out := &contract.Record{
		Time: e.Time.UTC(), DurationMs: e.Duration.Milliseconds(), Mode: e.Mode, Spec: e.Spec, Op: e.Match.Op, Fields: orEmpty(e.Match.Fields), Verdict: e.Verdict,
		Findings: []contract.Finding{}, Error: e.Error, Failed: e.Failed,
		Request: contract.RecordedRequest{Method: Mask(e.Request.Method), Host: Mask(e.Host), Path: where, Query: names(query), Headers: names(e.Request.Header), Auth: e.Auth},
	}
	if w.options.Cases {
		out.Case = Mask(e.Case)
	}
	values := &contract.RecordedValues{Path: path(e.Request.Path), Query: query, Headers: secrets.header(e.Request.Header)}
	values.Body, values.Truncated = secrets.body(e.Request.Body)
	out.Request.Values = values
	out.Request.Fields, out.Request.OtherFields = codec.Fields(e.Request.Body, e.names(0))
	for _, f := range e.Findings {
		f.At = Mask(f.At) // it can name a field that the client made up
		out.Findings = append(out.Findings, f)
	}
	if e.Gap != nil { // the emulator wrote it
		out.Gap = &contract.Gap{Op: Mask(e.Gap.Op), Fields: masked(e.Gap.Fields, false)}
	}
	if e.Response != nil {
		out.GoodFor = w.goodFor(e)
		out.Response = &contract.RecordedResponse{Status: e.Response.Status, Fault: e.Response.Header.Get(contract.FaultHeader) != "", Headers: names(withTrailers(e.Response))}
		if e.Shown != nil {
			out.Response.Errors = e.Shown.Errors
		}
		out.Response.Fields, out.Response.OtherFields = codec.Fields(e.Response.Body, e.names(e.Response.Status))
		values := &contract.RecordedValues{Headers: secrets.header(withTrailers(e.Response))}
		values.Body, values.Truncated = secrets.body(e.Response.Body)
		out.Response.Values = values
	}
	return out
}

// names are those that a body of the exchange can have: the request's for 0, or those of an answer with a status.
func (e Exchange) names(status int) map[string]bool {
	if e.Names == nil {
		return nil
	}
	return e.Names.Names(e.Match.Op, status)
}

// coordinate is a field of a GraphQL schema.
var coordinate = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]*\.[_A-Za-z][_0-9A-Za-z]*$`)

// byName leaves everything out of a record that the client or the emulator chose: values, and names that the
// specification does not have.
func byName(full *contract.Record, e Exchange) *contract.Record {
	out := *full
	out.Request.Values = nil
	if full.Response != nil {
		answer := *full.Response
		answer.Values, out.Response = nil, &answer
	}
	out.Findings = make([]contract.Finding, len(full.Findings))
	var asked, answered map[string]bool
	if len(full.Findings) > 0 {
		asked = e.names(0)
		if full.Response != nil {
			answered = e.names(full.Response.Status)
		}
	}
	for i, f := range full.Findings {
		declared := asked
		if strings.HasPrefix(f.Kind, "res.") {
			declared = answered
		}
		f.At = codec.Place(f.At, declared)
		out.Findings[i] = f
	}
	if full.Gap != nil {
		gap := contract.Gap{Op: full.Op, Fields: slices.DeleteFunc(slices.Clone(full.Gap.Fields), func(f string) bool { return !coordinate.MatchString(f) })}
		out.Gap = &gap
	}
	return &out
}

// names lists the names of headers in lower case, or those of parameters.
func names[M ~map[string][]string](of M) []string {
	_, isHeader := any(of).(http.Header)
	out := make([]string, 0, len(of))
	for name := range of {
		if isHeader {
			name = strings.ToLower(name)
		}
		out = append(out, Mask(name))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

func (w *Writer) addGap(r *contract.Record, hint string) bool {
	if !isGap(r.Verdict) {
		return false
	}
	fields := r.Fields
	if r.Verdict == contract.NotImplemented && r.Gap != nil {
		fields = r.Gap.Fields
	}
	w.gap(contract.GapEntry{Verdict: r.Verdict, Spec: r.Spec, Op: r.Op, Fields: fields, Count: 1, SampleSeq: r.Seq, Hint: hint,
		Sample: contract.GapSample{Method: r.Request.Method, Host: r.Request.Host, Path: r.Request.Path, Query: r.Request.Query}})
	return true
}

// maxUnknown is how many unknown calls are told apart. A client that makes up paths would fill the
// report otherwise.
const maxUnknown = 200

// gap counts one gap. An unknown call has no operation to name it, so its method, host and path do, and the hint: every
// GraphQL document goes to one address.
func (w *Writer) gap(e contract.GapEntry) {
	for i := range w.gaps.Gaps {
		o := &w.gaps.Gaps[i]
		sameCall := o.Sample.Method == e.Sample.Method && o.Sample.Host == e.Sample.Host && o.Sample.Path == e.Sample.Path && o.Hint == e.Hint
		if o.Verdict == e.Verdict && o.Spec == e.Spec && o.Op == e.Op && slices.Equal(o.Fields, e.Fields) &&
			(e.Op != "" || sameCall || len(w.gaps.Gaps) >= maxUnknown) {
			o.Count++
			return
		}
	}
	w.gaps.Gaps = append(w.gaps.Gaps, e)
}

// addFindings counts the findings of an exchange that they decided on. In a gap they do not count,
// except a foreign credential, which always does.
func (w *Writer) addFindings(r *contract.Record, planned func(i int) bool) bool {
	changed := false
	for i, f := range r.Findings {
		if !counts(r, f) {
			continue
		}
		v := contract.Violation{Verdict: contract.ResponseViolation, Spec: r.Spec, Op: r.Op, Kind: f.Kind, At: f.At, Rule: f.Rule, Count: 1, SampleSeq: r.Seq}
		if strings.HasPrefix(f.Kind, "req.") {
			v.Verdict = contract.RequestViolation
		}
		list := &w.violations.Violations
		if f.Level == contract.LevelRecord || planned(i) {
			list = &w.violations.Recorded
		}
		same := func(o contract.Violation) bool {
			return o.Spec == v.Spec && o.Op == v.Op && o.Kind == v.Kind && o.At == v.At && o.Rule == v.Rule
		}
		if i := slices.IndexFunc(*list, same); i >= 0 {
			(*list)[i].Count++
		} else {
			*list = append(*list, v)
		}
		changed = true
	}
	return changed
}

// counts tells whether a finding is one of the run's violations.
func counts(r *contract.Record, f contract.Finding) bool {
	judged := r.Verdict == contract.RequestViolation || r.Verdict == contract.ResponseViolation || r.Verdict == contract.OK || r.Error == contract.ClientGone || r.Error == contract.DisconnectPlanned
	return judged || contract.AlwaysFails(f.Kind)
}

func isGap(v contract.Verdict) bool {
	return v == contract.UnknownOperation || v == contract.UnscopedOperation || v == contract.NotImplemented
}

func (w *Writer) cover(r *contract.Record, e Exchange) bool {
	if r.Error != "" {
		return false
	}
	known := false
	for _, id := range operationsOf(r.Op, w.coverage.Operations) {
		if i := slices.IndexFunc(w.coverage.Operations, func(o contract.OperationCoverage) bool { return o.Op == id }); i >= 0 {
			w.coverOne(&w.coverage.Operations[i], r, e)
			known = true
		}
	}
	if known {
		w.count()
	}
	return known
}

// turn looks for lists that have a next page which no call asks for, and tells whether that changed. A call that asks counts
// however it ends, and also for another operation: GraphQL can go on with an inner list from any place.
func (w *Writer) turn(r *contract.Record, e Exchange) (changed bool) {
	if w.options.Cases { // most cases of a suite are about one page, and one of each list about all of them
		return false
	}
	for _, list := range e.Match.Lists {
		w.asked[list] = true
	}
	if e.Match.NextPage {
		for _, op := range operationsOf(r.Op, w.coverage.Operations) {
			w.paged[op] = true
		}
	}
	if e.Match.NextPage && e.Match.Lists == nil {
		w.asked[r.Op] = true
	}
	found := func(op, list string) {
		if w.more[op] == nil {
			w.more[op] = map[string]bool{}
		}
		w.more[op][list] = true
	}
	if r.Verdict == contract.OK && r.Response != nil && r.Response.Status < http.StatusBadRequest {
		if e.Shown != nil {
			for _, one := range e.Shown.More {
				found(one.Op, one.Field)
			}
			for _, op := range e.Shown.Ops {
				w.says(op, !slices.Contains(e.Shown.Silent, op))
			}
		} else {
			if e.More {
				found(r.Op, r.Op)
			}
			w.says(r.Op, !e.Silent)
		}
	}
	for i := range w.coverage.Operations {
		o := &w.coverage.Operations[i]
		if now := without(w.more[o.Op], w.asked); !slices.Equal(now, o.NextUnasked) {
			o.NextUnasked, changed = now, true
		}
		if now := w.silent[o.Op] && !w.told[o.Op] && !w.paged[o.Op]; now != o.NextUntold {
			o.NextUntold, changed = now, true
		}
	}
	return changed
}

// says notes whether a good answer of an operation told that there is a next page, or that there is none.
func (w *Writer) says(op string, told bool) {
	if told {
		w.told[op] = true
	} else {
		w.silent[op] = true
	}
}

// operationsOf takes the operations of one exchange apart: those of a GraphQL document are joined with +. An id of
// OpenAPI can have a + in it.
func operationsOf(op string, scoped []contract.OperationCoverage) []string {
	if slices.ContainsFunc(scoped, func(o contract.OperationCoverage) bool { return o.Op == op }) {
		return []string{op}
	}
	return strings.Split(op, "+")
}

func (w *Writer) coverOne(o *contract.OperationCoverage, r *contract.Record, e Exchange) {
	ok, paged := r.Verdict == contract.OK && r.Response != nil && r.Response.Status < 400, e.Match.NextPage // an error exercises nothing
	if e.Shown != nil {
		ok, paged = ok && slices.Contains(e.Shown.Ops, o.Op), slices.Contains(e.Shown.Paged, o.Op)
		for _, f := range e.Shown.Fields {
			if ok && f.Op == o.Op {
				o.FieldsMissing = slices.DeleteFunc(o.FieldsMissing, func(missing string) bool { return missing == f.Field })
			}
		}
	}
	if ok {
		o.OK++
		if paged {
			o.PagesFollowed++
		}
		w.answered(o, e)
	} else {
		o.Other++
	}
	if r.Response != nil && !slices.Contains(o.Statuses, r.Response.Status) {
		o.Statuses = append(o.Statuses, r.Response.Status)
		slices.Sort(o.Statuses)
	}
}

// answered takes away from the fields that no answer had those that this one has.
func (w *Writer) answered(o *contract.OperationCoverage, e Exchange) {
	f := w.fields[o.Op]
	if f == nil {
		f = &fields{has: map[string]bool{}, lacked: map[string]bool{}, unset: map[string]bool{}, set: map[string]bool{}, unsure: map[string]bool{}}
		w.fields[o.Op] = f
	}
	if contract.IsGraphQL(o.Op) { // an answer has what the query asks for, so only what the plan reads can be missing
		for _, at := range w.options.Reads[o.Op] {
			f.lacked[at] = true
		}
		if e.Shown != nil {
			for _, one := range e.Shown.Has {
				if one.Op == o.Op {
					f.has[one.Field] = true
				}
			}
		}
	}
	for _, at := range e.Has {
		f.has[at] = true
	}
	for _, at := range e.Lacks {
		f.lacked[at] = true
	}
	for _, at := range e.Unset {
		f.unset[at] = true
	}
	for _, at := range e.Set {
		f.set[at] = true
	}
	for _, at := range e.Unsure {
		f.unsure[at] = true
	}
	o.Unsure = without(f.unsure, nil)
	f.untold = f.untold || e.Untold
	o.Unanswered, o.Defaults, o.Untold = without(f.lacked, f.has), without(f.unset, f.set), f.untold && len(f.has)+len(f.lacked) == 0
	o.Read = nil
	for _, at := range w.options.Reads[o.Op] {
		if isBelow(at, o.Unanswered) || isBelow(at, o.Defaults) {
			o.Read = append(o.Read, at)
		}
	}
}

// without gives the places of one set that are not in another, sorted; nil for none.
func without(of, those map[string]bool) []string {
	var out []string
	for _, at := range slices.Sorted(maps.Keys(of)) {
		if !those[at] {
			out = append(out, at)
		}
	}
	return out
}

// isBelow tells whether a place is one of a list, or in one of them.
func isBelow(at string, places []string) bool {
	return slices.ContainsFunc(places, func(p string) bool { return at == p || strings.HasPrefix(at, strings.TrimSuffix(p, "/*")+"/") })
}

// fields are the places in the answers of an operation: those that one had, and those that one lacked; and of those whose
// default value looks as if they were forgotten, those that had it and those that had another one.
type fields struct {
	has, lacked map[string]bool
	unset, set  map[string]bool
	unsure      map[string]bool // of the requests
	untold      bool            // there was an answer of which the specification declares none
}

func (w *Writer) count() {
	for _, use := range contract.Uses() {
		*w.coverage.Of(use) = contract.UseCoverage{Missing: []string{}}
	}
	for _, o := range w.coverage.Operations {
		use := w.coverage.Of(o.Use)
		use.Scoped++
		if o.OK > 0 && len(o.FieldsMissing) == 0 {
			use.Exercised++
		} else {
			use.Missing = append(use.Missing, o.Op)
		}
	}
}

// whyEscaped says what a call to a host can be that no route has. A client that asks for its token first goes to the
// address of the vendor's, and the one in harness.yaml can be wrong.
func (w *Writer) whyEscaped(host string, unmapped bool) string {
	if strings.HasPrefix(host, google.MetadataHost+":") {
		return "a Google client that has no credentials asks for some there. Give it the emulator's"
	}
	token, setting := "", "oauth2.tokenUrl"
	if own := w.options.SignIn; own.Token != nil {
		token = own.Token.Op
	} else if own.JWT != nil { // a folder has one address for tokens
		token, setting = own.JWT.Op, "jwtBearer.tokenUrl"
	}
	if !unmapped || token == "" || w.options.Config == nil {
		return ""
	}
	if slices.ContainsFunc(w.coverage.Operations, func(o contract.OperationCoverage) bool { return o.Op == token && len(o.Statuses) > 0 }) {
		return "" // it has been there
	}
	op, _ := w.options.Scope.Operation(token)
	for _, r := range w.options.Config.Routes {
		if r.Spec == op.Spec && len(r.Hosts) > 0 && !slices.Contains(r.Hosts, host) {
			return "no route in " + contract.ConfigFile + " has this host. When the vendor gives out its tokens there, " + setting + " has to say so: tokens come from " + r.Hosts[0] + " now"
		}
	}
	return ""
}

// Escape counts a connection to a host that missed the configured endpoint. With unmapped it is listed
// as an unknown operation too, because no specification answers for the host.
func (w *Writer) Escape(method, host string, at time.Time, unmapped bool) error {
	host = Mask(host)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.escapes++
	i := slices.IndexFunc(w.violations.Escapes, func(e contract.Escape) bool { return e.Host == host })
	if i < 0 && len(w.violations.Escapes) >= maxUnknown {
		i, host = len(w.violations.Escapes)-1, w.violations.Escapes[len(w.violations.Escapes)-1].Host
	}
	if i >= 0 {
		w.violations.Escapes[i].Count++
	} else {
		w.violations.Escapes = append(w.violations.Escapes, contract.Escape{Host: host, Count: 1, FirstTime: at.UTC(), Hint: w.whyEscaped(host, unmapped)})
	}
	err := w.save(contract.ViolationsFile, w.violations)
	if unmapped {
		w.gap(contract.GapEntry{Verdict: contract.UnknownOperation, Fields: []string{}, Count: 1,
			Sample: contract.GapSample{Method: cmp.Or(Mask(method), "CONNECT"), Host: host, Query: []string{}}})
		err = errors.Join(err, w.save(contract.GapReportFile, w.gaps))
	}
	return err
}
