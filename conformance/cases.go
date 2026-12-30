package conformance

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// caseTime is how long a case may take. A client that waits for longer hangs.
const caseTime = 30 * time.Second

// testCase is one case. It runs first, and is judged when the run has ended and its records are written.
type testCase struct {
	id, op    string
	auth      string // the kind of credential; empty: the first of the scope
	bad       bool   // with a token that the emulator did not make
	badSecret bool   // of a client that gets a token for it
	faults    []contract.Fault
	seed      *contract.Scenario
	// run makes the calls.
	run func(ctx context.Context, c *caller) error
	// judge says why the case failed; empty when it passed.
	judge func(o *outcome) string
	notes []string // what was not looked at
	fails string   // why it fails without being run
}

// outcome is what there is to judge a case by.
type outcome struct {
	outputs []Output
	err     error
	hangs   bool
	calls   []exchange         // of its client
	state   state              // what the emulator held when it began
	records []*contract.Record // of the transcript, in the same order
	broken  string             // why the case could not begin
	notes   []string           // what was not looked at, as it turned out
	wary    []string           // what can be a mistake
	known   names              // of the answer that is compared
	raw     bool               // its calls were made without a client library
}

// of gives the exchanges of one operation: a client can call others, such as the token exchange.
func (o *outcome) of(op string) (records []*contract.Record, calls []exchange) {
	for i, r := range o.records {
		if r.Op == op && i < len(o.calls) {
			records, calls = append(records, r), append(calls, o.calls[i])
		}
	}
	return records, calls
}

// caller calls operations in one case.
type caller struct {
	call    func(ctx context.Context, op string, params map[string]any) (Output, error) // with the binding
	raw     func(ctx context.Context, op string, params map[string]any) (Output, error)
	open    func(ctx context.Context, first *http.Request, address *url.URL) error          // as it stands
	token   func(ctx context.Context) (string, error)                                       // for client credentials
	with    func(ctx context.Context, op string, params map[string]any, token string) error // a raw call with a token; empty: with none
	sent    func() []exchange                                                               // so far
	reads   func(op, name string) bool                                                      // whether the binding read a parameter in an earlier case
	outputs []Output
}

// run runs every case and writes conformance.json beside the reports.
func (d *driver[C]) run(ctx context.Context) (*contract.ConformanceResult, []string, error) {
	cases := d.cases()
	outcomes := make([]*outcome, len(cases))
	for i, c := range cases {
		o, err := d.runCase(ctx, c)
		if err != nil {
			return nil, nil, errors.Join(fmt.Errorf("%s: %w", c.id, err), d.Stop())
		}
		outcomes[i] = o
	}
	if err := d.Stop(); err != nil {
		return nil, nil, err
	}
	records, err := report.Records(d.dir)
	if err != nil {
		return nil, nil, err
	}
	byCase := map[string][]*contract.Record{}
	for _, r := range records {
		byCase[r.Case] = append(byCase[r.Case], r)
	}
	results := []contract.CaseResult{}
	for i, c := range cases {
		outcomes[i].records = byCase[c.id]
		results = append(results, d.caseResult(c, outcomes[i]))
	}
	data, err := files.Read(os.DirFS(d.dir), contract.CoverageFile)
	if err != nil {
		return nil, nil, err
	}
	coverage, err := contract.ParseCoverageReport(contract.CoverageFile, data)
	if err != nil {
		return nil, nil, err
	}
	missing, unchecked, unused := d.effects()
	for i := range missing {
		missing[i].Reason = d.show(missing[i].Reason)
	}
	for _, of := range []map[string][]string{d.unmapped, d.undeclared} {
		for op, list := range of {
			for i := range list {
				list[i] = d.show(list[i])
			}
			slices.Sort(list)
			of[op] = slices.Compact(list)
		}
	}
	out := d.result(append(results, missing...), coverage)
	out.Unchecked, out.Unused = unchecked, unused
	data, err = contract.JSON(out)
	if err != nil {
		return nil, nil, err
	}
	if err := files.Write(d.dir, contract.ConformanceFile, data, 0o644); err != nil {
		return nil, nil, err
	}
	gate, err := report.NewGate("bar", "all")
	if err != nil {
		return nil, nil, err
	}
	judged, err := gate.Judge(d.dir)
	if err != nil {
		return nil, nil, err
	}
	return out, append(judged.Reasons, judged.NotJudged...), nil
}

func (d *driver[C]) caseResult(c testCase, o *outcome) contract.CaseResult {
	r := contract.CaseResult{ID: c.id, Op: c.op, Result: passed, Verdicts: []contract.Verdict{}, Seqs: []int{}}
	for _, record := range o.records {
		r.Verdicts, r.Seqs = append(r.Verdicts, record.Verdict), append(r.Seqs, record.Seq)
	}
	reason := c.fails
	switch {
	case reason != "":
	case o.hangs:
		reason = "it does not end in time"
	case o.broken != "":
		reason = o.broken
	default:
		reason = c.judge(o)
	}
	if reason != "" {
		r.Result, r.Reason = failed, d.show(reason)
		return r
	}
	for _, list := range []struct {
		from []string
		to   *[]string
	}{{o.wary, &r.Wary}, {append(slices.Clone(c.notes), o.notes...), &r.Notes}} {
		slices.Sort(list.from)
		for _, note := range slices.Compact(list.from) {
			*list.to = append(*list.to, d.show(note))
		}
	}
	r.Reason = strings.Join(append(slices.Clone(r.Wary), r.Notes...), "; ")
	return r
}

// show is a text as the run writes it: with the values that stand in it only at the level debug.
func (d *driver[C]) show(text string) string {
	return report.Mask(said.Show(text, d.level == report.Debug))
}

func (d *driver[C]) runCase(ctx context.Context, c testCase) (*outcome, error) {
	o := &outcome{}
	if c.fails != "" {
		return o, nil
	}
	if err := d.Admin(ctx, http.MethodPost, "/_emu/reset", struct{}{}, nil); err != nil {
		return nil, err
	}
	if c.seed != nil {
		if err := d.Admin(ctx, http.MethodPost, "/_emu/seed", c.seed, nil); err != nil {
			o.broken = "the emulator refuses the seed: " + err.Error()
			return o, nil
		}
	}
	if err := d.Admin(ctx, http.MethodGet, "/_emu/state", nil, &o.state); err != nil {
		return nil, err
	}
	if err := d.Admin(ctx, http.MethodPut, "/_emu/faults", contract.FaultList{Faults: orNone(c.faults)}, nil); err != nil {
		return nil, err
	}
	kind := c.auth
	if kind == "" {
		kind = d.kinds()[0]
	}
	t := &transport{next: d.Network, id: c.id, bad: c.bad, badSecret: c.badSecret, tokenURL: d.auth[contract.AuthOAuth2].TokenURL, keys: d.folder.SignIn.Keys, keyIsUser: d.folder.SignIn.Basic != (contract.BasicAuth{})}
	client, err := d.suite.NewClient(Endpoint{URL: d.Proxy.URL() + "/", GraphQLURL: d.Proxy.URL() + d.folder.GraphQLPath(), Transport: t, Auth: d.auth[kind]})
	if err != nil { // the other kinds of auth can work
		o.broken = fmt.Sprintf("NewClient with %s: %s", kind, said.Error(err))
		return o, nil
	}
	caller, read := &caller{sent: t.seen}, map[string]*asked{} // of this case only: a binding that hangs goes on beside the next one
	known := map[string]map[string]bool{}
	for op, names := range d.used {
		known[op] = maps.Clone(names)
	}
	var withoutLibrary atomic.Bool
	caller.reads = func(op, name string) bool { return known[op][name] }
	caller.raw = func(ctx context.Context, op string, params map[string]any) (Output, error) {
		scoped, _ := d.folder.Scope.Operation(op)
		withoutLibrary.Store(true)
		return d.raw(ctx, t, d.auth[kind], scoped, params)
	}
	caller.open = func(ctx context.Context, first *http.Request, address *url.URL) error {
		return d.open(ctx, t, first, address)
	}
	caller.token = func(ctx context.Context) (string, error) { return d.clientToken(ctx, t, d.auth[kind]) }
	caller.with = func(ctx context.Context, op string, params map[string]any, token string) error {
		scoped, _ := d.folder.Scope.Operation(op)
		auth := d.auth[contract.AuthOAuth2] // with a key beside the token, where the vendor wants both
		auth.Token = token
		resp, err := d.send(ctx, t, auth, scoped, params)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}
	caller.call = func(ctx context.Context, op string, params map[string]any) (Output, error) {
		if read[op] == nil {
			read[op] = &asked{}
		}
		out, err := d.suite.Bindings[op](ctx, client, Input{params: params, asked: read[op], names: d.names(op),
			raw: func(ctx context.Context, params map[string]any) (Output, error) { return caller.raw(ctx, op, params) }})
		caller.outputs = append(caller.outputs, out)
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, d.limit)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- guarded(func() error { return c.run(ctx, caller) }) }()
	select {
	case o.err = <-done:
	case <-ctx.Done():
		select {
		case o.err = <-done: // it heard of the end
		case <-time.After(time.Second):
		}
		o.hangs = true
	}
	o.calls = t.seen()
	if !o.hangs { // or else the case still writes them
		o.outputs, o.raw = caller.outputs, withoutLibrary.Load()
		for op, names := range read {
			if d.used[op] == nil {
				d.used[op] = map[string]bool{}
			}
			maps.Copy(d.used[op], names.all())
		}
	}
	return o, nil
}

// names lists the parameters that the driver knows of an operation.
func (d *driver[C]) names(id string) []string {
	op, _ := d.folder.Scope.Operation(id)
	var out []string
	if codec := d.codecs[op.Spec]; codec != nil {
		for _, p := range codec.Params(id) {
			out = append(out, p.Name)
		}
	}
	return out
}

// kinds are the kinds of auth of the scope. One that has none yet, because the token exchange of its App is
// another issue's work, is tried with the emulator's own token.
func (d *driver[C]) kinds() []string {
	if len(d.folder.Scope.Auth) == 0 {
		return []string{contract.AuthPAT}
	}
	return d.folder.Scope.Auth
}

// guarded gives a panic of a binding as an error, so that the other cases run.
func guarded(f func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = panicked{p}
		}
	}()
	return f()
}

// panicked is a panic of a binding. What it says can repeat anything.
type panicked struct{ with any }

func (p panicked) Error() string { return "the binding panics: " + said.Value(p.with) }

// ownError is an error that the driver itself makes. Its text has no value.
type ownError string

func (e ownError) Error() string { return string(e) }

// whyNot is what the driver could not do, and the error that says why.
type whyNot struct {
	what string
	err  error
}

func (e whyNot) Error() string { return e.what + ": " + errorText(e.err) }
func (e whyNot) Unwrap() error { return e.err }

// errorText says what an error of a client is.
func errorText(err error) string {
	switch err := err.(type) { //nolint:errorlint // what wraps one says more, which nothing knows
	case nil:
		return "none"
	case ownError, statusError, panicked, whyNot:
		return err.Error()
	}
	return said.Error(err)
}

func orNone(list []contract.Fault) []contract.Fault {
	if list == nil {
		return []contract.Fault{}
	}
	return list
}

// cases makes the cases of every operation, in the order of the scope.
func (d *driver[C]) cases() []testCase {
	var out []testCase
	for _, op := range d.folder.Scope.Operations {
		if d.suite.Bindings[op.ID] != nil {
			out = append(out, d.casesOf(op)...)
			continue
		}
		if kind := d.exchangeOf(op); kind != "" {
			out = append(out, d.exchangeCases(op, kind)...)
			continue
		}
		out = append(out, testCase{id: op.ID + "/binding", op: op.ID, fails: "the suite has no binding for it"})
	}
	return out
}

// misfits has one failing case for each file whose parameters the specification does not allow. Every other case of the
// operation would say the same.
func (d *driver[C]) misfits(op contract.ScopeOperation) []testCase {
	c := d.codecs[op.Spec]
	if c == nil {
		return nil
	}
	var out []testCase
	for _, file := range d.files {
		written := file.Operations[op.ID]
		wrong := c.Misfit(op.ID, written.Params)
		for _, nothing := range written.NotFound {
			for _, one := range c.Misfit(op.ID, merged(written.Params, nothing)) {
				if !slices.Contains(wrong, one) && !slices.Contains(wrong, "in notFound, "+one) {
					wrong = append(wrong, "in notFound, "+one)
				}
			}
		}
		if len(wrong) > 0 {
			name := cmp.Or(file.name, "cases")
			out = append(out, testCase{id: op.ID + "/params/" + name, op: op.ID, fails: "the specification does not allow these parameters, so nothing else was tried: " + strings.Join(wrong, "; ")})
		}
	}
	return out
}

func (d *driver[C]) casesOf(op contract.ScopeOperation) []testCase {
	if out := d.misfits(op); len(out) > 0 {
		d.untriedOps[op.ID] = true
		return out
	}
	var out []testCase
	for _, file := range d.files {
		written, ok := file.Operations[op.ID]
		if !ok {
			if file.name == "" {
				out = append(out, testCase{id: op.ID + "/valid", op: op.ID, fails: "cases.yaml does not have the operation"})
			}
			continue
		}
		name := func(kind string) string { return strings.TrimSuffix(op.ID+"/"+kind+"/"+file.name, "/") }
		for _, kind := range d.kinds() {
			out = append(out, d.valid(op, name("valid/"+kind), kind, written))
		}
		for i, nothing := range written.NotFound {
			id := name("error/404")
			if i > 0 {
				id += "#" + strconv.Itoa(i+1)
			}
			out = append(out, d.refused(op, id, http.StatusNotFound, merged(written.Params, nothing), nil, false))
		}
		if op.Pagination != contract.PaginationNone && (file.name == "" || written.Paginate != nil) {
			out = append(out, d.paginated(op, name("paginated"), written))
		}
		if file.name != "" {
			continue // the rest does not depend on the parameters
		}
		if c := d.codecs[op.Spec]; c != nil {
			out = append(out, d.parameterCases(c, op, written.Params)...)
		}
		out = append(out, d.refused(op, op.ID+"/error/401", http.StatusUnauthorized, written.Params, nil, true))
		out = append(out, d.statusCases(op, written)...)
		for _, fault := range d.scopeFaults(op.ID) {
			out = append(out, testCase{id: op.ID + "/fault/" + fault.Kind, op: op.ID, faults: []contract.Fault{fault},
				run:   func(ctx context.Context, c *caller) error { _, err := c.call(ctx, op.ID, written.Params); return err },
				judge: func(o *outcome) string { return recovered(o, op.ID) }})
		}
	}
	out = append(out, d.effectCases(op)...)
	if op.Use == contract.UseRead && d.onlyEmpty(op.ID) {
		out = append(out, testCase{id: op.ID + "/valid/objects", op: op.ID, fails: "every expect of it is empty, and an emulator that always answers nothing would pass: one case has to have objects"})
	}
	return out
}

// onlyEmpty tells whether an operation has written answers, and all of them are empty.
func (d *driver[C]) onlyEmpty(op string) bool {
	empty := false
	for _, file := range d.files {
		if expect := file.Operations[op].Expect; expect != nil {
			if !expect.Empty {
				return false
			}
			empty = true
		}
	}
	return empty
}

func merged(a, b map[string]any) map[string]any {
	out := maps.Clone(a)
	if out == nil {
		out = map[string]any{}
	}
	maps.Copy(out, b)
	return out
}

// allOK wants the verdict ok for every exchange of a case, and one of them for the operation.
func allOK(o *outcome, op string) string {
	if p, isPanic := errors.AsType[panicked](o.err); isPanic {
		return p.Error()
	}
	for _, r := range o.records {
		if r.Verdict == contract.OK {
			continue
		}
		reason := string(r.Verdict)
		if r.Error != "" {
			reason = strings.TrimSuffix(r.Error+": "+r.Failed, ": ")
		}
		for _, f := range r.Findings {
			reason += "; " + f.Kind + " at " + f.At + ": " + f.Rule
		}
		what := r.Op
		if what == "" {
			what = r.Request.Method + " " + r.Request.Path
		}
		return fmt.Sprintf("record %d of %s: %s", r.Seq, what, reason)
	}
	if records, _ := o.of(op); len(records) == 0 {
		return "the client made no call of the operation: " + others(o, op)
	}
	return ""
}

func (d *driver[C]) valid(op contract.ScopeOperation, id, kind string, written contract.OperationCases) testCase {
	c := testCase{id: id, op: op.ID, auth: kind,
		run: func(ctx context.Context, c *caller) error { _, err := c.call(ctx, op.ID, written.Params); return err }}
	if kind == contract.AuthBasic && d.folder.SignIn.Basic.IsSigned() {
		c.notes = append(c.notes, "nothing checked the signature of the request")
	}
	if len(d.folder.Scope.Auth) == 0 {
		c.notes = append(c.notes, "the scope has no kind of auth yet, so the emulator's own token was used")
	}
	if codec := d.codecs[op.Spec]; codec != nil {
		if untried := d.untried(codec, op); len(untried) > 0 {
			c.notes = append(c.notes, "no value was tried for "+strings.Join(untried, ", "))
		}
	}
	c.judge = func(o *outcome) string {
		if reason := allOK(o, op.ID); reason != "" {
			return reason
		}
		if o.err != nil {
			return "the client has an error: " + errorText(o.err)
		}
		_, calls := o.of(op.ID)
		if written.Expect == nil {
			const missing = "cases.yaml has no expect, so nothing shows that the answer is right"
			if op.Use == contract.UseRead {
				return missing
			}
			o.notes = append(o.notes, missing)
		}
		return d.compare(op, written.Expect, o, calls[len(calls)-1:], o.outputs)
	}
	return c
}

// refused is a case that has to end with an error of the vendor, and with one of the client.
func (d *driver[C]) refused(op contract.ScopeOperation, id string, status int, params map[string]any, faults []contract.Fault, bad bool) testCase {
	return testCase{id: id, op: op.ID, bad: bad, faults: faults,
		run: func(ctx context.Context, c *caller) error { _, err := c.call(ctx, op.ID, params); return err },
		judge: func(o *outcome) string {
			if reason := allOK(o, op.ID); reason != "" {
				if d.codecs[op.Spec] != nil && !d.codecs[op.Spec].Declares(op.ID, status) {
					reason += fmt.Sprintf(". Neither the specification nor the plan has %d for %s: when the vendor answers so, add it to the errors of the operation in the plan, with errorDocs", status, op.ID)
				}
				return reason
			}
			_, calls := o.of(op.ID)
			switch got := calls[len(calls)-1].status; {
			case got != status:
				return fmt.Sprintf("the answer has the status %d", got)
			case o.err == nil:
				return fmt.Sprintf("the client takes the status %d for an answer", status)
			}
			return ""
		}}
}

// exchangeOf gives the kind of auth whose client calls an operation by itself.
func (d *driver[C]) exchangeOf(op contract.ScopeOperation) string {
	for kind, id := range d.folder.Scope.Requests.TokenExchange {
		if op.Use == contract.UseAuth && id == op.ID && d.auth[kind].Kind != "" {
			return kind
		}
	}
	return ""
}

// exchangeCases bring a token exchange about with a client of its kind, which needs a token for the call
// of another operation.
func (d *driver[C]) exchangeCases(op contract.ScopeOperation, kind string) []testCase {
	var other string
	var params map[string]any
	for _, o := range d.folder.Scope.Operations {
		if written, ok := d.files[0].Operations[o.ID]; ok && d.suite.Bindings[o.ID] != nil {
			other, params = o.ID, written.Params
			break
		}
	}
	if other == "" {
		return []testCase{{id: op.ID + "/valid/" + kind, op: op.ID, fails: "no other operation has a binding, so no client asks for a token"}}
	}
	call := func(ctx context.Context, c *caller) error { _, err := c.call(ctx, other, params); return err }
	notes := []string{"its parameters and its body were not tried"}
	if kind == contract.AuthOAuth2 {
		notes = nil // RFC 6749 says what they are, and the proxy looks at them in every case
	}
	out := []testCase{{id: op.ID + "/valid/" + kind, op: op.ID, auth: kind, run: call, notes: notes, judge: func(o *outcome) string {
		if reason := allOK(o, op.ID); reason != "" {
			return reason
		}
		if o.err != nil {
			return "the client has an error: " + errorText(o.err)
		}
		return ""
	}}}
	if kind == contract.AuthOAuth2 {
		scoped, _ := d.folder.Scope.Operation(other)
		out = append(out, d.clientCases(op, scoped, params)...)
	}
	for _, status := range d.errorsOf(op) {
		if kind == contract.AuthOAuth2 && status == http.StatusUnauthorized { // which a wrong secret has brought about
			continue
		}
		c := d.refused(op, op.ID+"/error/"+strconv.Itoa(status), status, nil, []contract.Fault{{Kind: "status", Op: op.ID, Status: status}}, false)
		c.auth, c.run = kind, call
		out = append(out, c)
	}
	return out
}
