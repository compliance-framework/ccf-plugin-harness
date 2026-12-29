// Package report writes what happened in a run and judges it. Nothing it writes holds a credential, and
// it names no owner of a fault.
package report

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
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
	Gap      *contract.Gap
	Error    string
	Names    codec.Namer // what tells which names are the specification's; nil: nothing does
}

// Options say what a run is judged by.
type Options struct {
	Scope  *contract.Scope
	Config *contract.Config
	FailOn string // the gate, for the report
	Level  Level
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
}

// warningFile stands beside the reports of a run at debug, and says what they hold.
const warningFile = "NOT-FOR-SHARING.txt"

// New starts the reports in a folder that has none yet, so that two runs cannot mix.
func New(dir string, o Options) (*Writer, error) {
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
	w := &Writer{dir: dir, transcript: f, options: o, auth: map[string]bool{},
		secrets: credentials{headers: map[string]bool{"Authorization": true, "Proxy-Authorization": true, "Cookie": true, "Set-Cookie": true}}}
	for _, name := range codec.AuthHeaders(o.Scope.Auth) {
		w.secrets.headers[http.CanonicalHeaderKey(name)] = true
	}
	for _, op := range o.Scope.Operations {
		w.auth[op.ID] = op.Use == contract.UseAuth
	}
	w.gaps.Gaps = []contract.GapEntry{}
	w.violations = contract.ViolationReport{Violations: []contract.Violation{}, Recorded: []contract.Violation{}, Escapes: []contract.Escape{},
		Bar: contract.TheBar().Version, FailOn: o.FailOn}
	w.coverage.Operations = []contract.OperationCoverage{}
	for _, op := range o.Scope.Operations {
		w.coverage.Operations = append(w.coverage.Operations, contract.OperationCoverage{Op: op.ID, Use: op.Use, Statuses: []int{}, FieldsMissing: []string{}})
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

func (w *Writer) save(name string, v any) error {
	data, err := contract.JSON(v)
	if err != nil {
		return err
	}
	return files.Write(w.dir, name, data, 0o644)
}

// Add appends an exchange to the transcript and brings the reports up to date.
func (w *Writer) Add(e Exchange) error {
	full := w.record(e)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	full.Seq = w.seq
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
	if w.addGap(record) {
		err = w.save(contract.GapReportFile, w.gaps)
	}
	if w.addFindings(record) {
		err = errors.Join(err, w.save(contract.ViolationsFile, w.violations))
	}
	if w.cover(record, e.Match.NextPage) {
		err = errors.Join(err, w.save(contract.CoverageFile, w.coverage))
	}
	return err
}

// record is an exchange with its values, but for its credentials.
func (w *Writer) record(e Exchange) *contract.Record {
	secrets := w.secrets
	secrets.fields, secrets.unknown = w.auth[e.Match.Op], e.Match.Op == ""
	where := e.Match.Path
	if e.Match.Op == "" {
		where = path(e.Request.Path) // or else nobody could add the operation
	}
	query := secrets.query(e.Request.RawQuery)
	out := &contract.Record{
		Time: e.Time.UTC(), DurationMs: e.Duration.Milliseconds(), Mode: e.Mode, Spec: e.Spec, Op: e.Match.Op, Fields: orEmpty(e.Match.Fields), Verdict: e.Verdict,
		Findings: []contract.Finding{}, Error: e.Error,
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
		out.Response = &contract.RecordedResponse{Status: e.Response.Status, Fault: e.Response.Header.Get(contract.FaultHeader) != "", Headers: names(e.Response.Header)}
		out.Response.Fields, out.Response.OtherFields = codec.Fields(e.Response.Body, e.names(e.Response.Status))
		values := &contract.RecordedValues{Headers: secrets.header(e.Response.Header)}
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

func (w *Writer) addGap(r *contract.Record) bool {
	if !isGap(r.Verdict) {
		return false
	}
	fields := r.Fields
	if r.Verdict == contract.NotImplemented && r.Gap != nil {
		fields = r.Gap.Fields
	}
	w.gap(contract.GapEntry{Verdict: r.Verdict, Spec: r.Spec, Op: r.Op, Fields: fields, Count: 1, SampleSeq: r.Seq,
		Sample: contract.GapSample{Method: r.Request.Method, Host: r.Request.Host, Path: r.Request.Path, Query: r.Request.Query}})
	return true
}

// maxUnknown is how many unknown calls are told apart. A client that makes up paths would fill the
// report otherwise.
const maxUnknown = 200

// gap counts one gap. An unknown call has no operation to name it, so its method, host and path do.
func (w *Writer) gap(e contract.GapEntry) {
	for i := range w.gaps.Gaps {
		o := &w.gaps.Gaps[i]
		sameCall := o.Sample.Method == e.Sample.Method && o.Sample.Host == e.Sample.Host && o.Sample.Path == e.Sample.Path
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
func (w *Writer) addFindings(r *contract.Record) bool {
	changed := false
	for _, f := range r.Findings {
		if !counts(r, f) {
			continue
		}
		v := contract.Violation{Verdict: contract.ResponseViolation, Spec: r.Spec, Op: r.Op, Kind: f.Kind, At: f.At, Rule: f.Rule, Count: 1, SampleSeq: r.Seq}
		if strings.HasPrefix(f.Kind, "req.") {
			v.Verdict = contract.RequestViolation
		}
		list := &w.violations.Violations
		if f.Level == contract.LevelRecord {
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
	judged := r.Verdict == contract.RequestViolation || r.Verdict == contract.ResponseViolation || r.Verdict == contract.OK || r.Error == contract.ClientGone
	return judged || contract.AlwaysFails(f.Kind)
}

func isGap(v contract.Verdict) bool {
	return v == contract.UnknownOperation || v == contract.UnscopedOperation || v == contract.NotImplemented
}

func (w *Writer) cover(r *contract.Record, nextPage bool) bool {
	i := slices.IndexFunc(w.coverage.Operations, func(o contract.OperationCoverage) bool { return o.Op == r.Op })
	if i < 0 || r.Error != "" {
		return false
	}
	o := &w.coverage.Operations[i]
	if r.Verdict == contract.OK && r.Response != nil && r.Response.Status < 400 { // an error exercises nothing
		o.OK++
		if nextPage {
			o.PagesFollowed++
		}
	} else {
		o.Other++
	}
	if r.Response != nil && !slices.Contains(o.Statuses, r.Response.Status) {
		o.Statuses = append(o.Statuses, r.Response.Status)
		slices.Sort(o.Statuses)
	}
	w.count()
	return true
}

func (w *Writer) count() {
	for _, use := range contract.Uses() {
		*w.coverage.Of(use) = contract.UseCoverage{Missing: []string{}}
	}
	for _, o := range w.coverage.Operations {
		use := w.coverage.Of(o.Use)
		use.Scoped++
		if o.OK > 0 {
			use.Exercised++
		} else {
			use.Missing = append(use.Missing, o.Op)
		}
	}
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
		w.violations.Escapes = append(w.violations.Escapes, contract.Escape{Host: host, Count: 1, FirstTime: at.UTC()})
	}
	err := w.save(contract.ViolationsFile, w.violations)
	if unmapped {
		w.gap(contract.GapEntry{Verdict: contract.UnknownOperation, Fields: []string{}, Count: 1,
			Sample: contract.GapSample{Method: cmp.Or(Mask(method), "CONNECT"), Host: host, Query: []string{}}})
		err = errors.Join(err, w.save(contract.GapReportFile, w.gaps))
	}
	return err
}
