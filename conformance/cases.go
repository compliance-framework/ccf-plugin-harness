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
	"github.com/compliance-framework/ccf-plugin-harness/internal/bench"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// caseTime is how long a case may take. A client that waits for longer hangs.
const caseTime = 30 * time.Second

// testCase is one case. It runs first, and is judged when the run has ended and its records are written.
type testCase struct {
	id, op    string
	region    string // that a client of AWS signs for; empty: that of cases.yaml
	auth      string // the kind of credential; empty: the first of the scope, or none where the scope wants none
	bad       bool   // with a token that the emulator did not make
	badSecret bool   // of a client that gets a token for it
	refuses   bool   // it has to end with an error, which NewClient can have too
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
	records []*contract.Record // of the transcript, which can have another order when a client makes calls side by side
	broken  string             // why the case could not begin, or was given up
	astray  string             // where the client went instead of the emulator
	closing string             // what went wrong when the client was closed
	atOnce  bool               // NewClient has the error that the case is for
	lost    bool               // its calls did not say which case they are of
	notes   []string           // what was not looked at, as it turned out
	wary    []string           // what can be a mistake
	known   names              // of the answer that is compared
	raw     bool               // its calls were made without a client library
	past    bool               // a call came that did not go through its transport
}

// of gives the exchanges of one operation: a client can call others, such as the token exchange.
func (o *outcome) of(op string) (records []*contract.Record, calls []exchange) {
	for _, call := range o.calls {
		if i := slices.IndexFunc(o.records, func(r *contract.Record) bool { return r.Seq == call.seq }); i >= 0 && call.op == op {
			records, calls = append(records, o.records[i]), append(calls, call)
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
	held    state                                                                           // what the emulator held when the case began
	reads   func(op, name string) bool                                                      // whether the binding read a parameter in an earlier case
	outputs []Output

	as     func(ctx context.Context, kind, op string, params map[string]any) (Output, error)   // raw, with the credential of a kind
	in     func(ctx context.Context, region, op string, params map[string]any) (Output, error) // raw, signed for a region
	before []got                                                                               // of the cases before
	got    []got
}

// run runs every case and writes conformance.json beside the reports.
func (d *driver[C]) run(ctx context.Context) (*contract.ConformanceResult, []string, error) {
	cases := d.cases()
	outcomes := make([]*outcome, len(cases))
	for i, c := range cases {
		if why := d.leftOut(c, time.Now()); why != "" {
			outcomes[i] = &outcome{broken: why}
			continue
		}
		o, err := d.runCase(ctx, c)
		if err != nil {
			return nil, nil, errors.Join(fmt.Errorf("%s: %w", c.id, err), d.Stop())
		}
		outcomes[i] = o
	}
	d.calls.CloseIdleConnections()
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
	reasons := append(judged.Reasons, judged.NotJudged...)
	for i, reason := range reasons {
		if strings.HasPrefix(reason, "tls-failed,") {
			reasons[i] += ": " + bench.WhyRefused()
		}
	}
	return out, reasons, nil
}

const lostContext = "the client does not pass the context of the binding on, so its calls were taken for those of this case by their time"

func (d *driver[C]) caseResult(c testCase, o *outcome) contract.CaseResult {
	r := contract.CaseResult{ID: c.id, Op: c.op, Result: passed, Verdicts: []contract.Verdict{}, Seqs: []int{}}
	for _, record := range o.records {
		r.Verdicts, r.Seqs = append(r.Verdicts, record.Verdict), append(r.Seqs, record.Seq)
	}
	reason := c.fails
	switch {
	case reason != "":
	case o.broken != "":
		reason = o.broken
	case o.hangs:
		reason = "it does not end in time"
	default:
		reason = c.judge(o)
	}
	if reason != "" && o.astray != "" {
		reason += "; " + o.astray
	}
	if o.closing != "" {
		reason = strings.TrimPrefix(reason+"; "+o.closing, "; ")
	}
	if reason != "" {
		if o.lost {
			reason = lostContext + "; " + reason
		}
		r.Result, r.Reason = failed, d.show(reason)
		return r
	}
	if o.lost {
		o.notes = append(o.notes, lostContext)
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
	kind := d.kindOf(c)
	signedFor := func(auth Auth, region string) Auth {
		if auth.Region != "" {
			auth.Region = cmp.Or(region, d.files[0].region())
		}
		return auth
	}
	t := &transport{next: d.Network, id: c.id, isPlayed: len(c.faults) > 0, bad: c.bad, badSecret: c.badSecret, tokenURL: d.auth[contract.AuthOAuth2].TokenURL, signs: d.folder.SignIn.JWT != nil && d.folder.SignIn.JWT.Takes(contract.JWTAsToken), keys: d.folder.SignIn.Keys, keyIsUser: d.folder.SignIn.Basic != (contract.BasicAuth{})}
	scopedOp, _ := d.folder.Scope.Operation(c.op)
	t.graph, t.op = d.graphs[scopedOp.Spec], c.op
	t.proto, t.before, t.rpc = d.protos[scopedOp.Spec], d.before(scopedOp.Spec), d.calls
	t.aws = d.aws[scopedOp.Spec]
	t.slashes = d.folder.UsesProtobuf()
	d.watch.begin(t)
	endpoint := Endpoint{URL: d.Proxy.URL() + "/", GraphQLURL: d.Proxy.URL() + d.folder.GraphQLPath(), Transport: t, Auth: signedFor(d.auth[kind], c.region)}
	if d.folder.UsesProtobuf() {
		endpoint.GRPC, endpoint.caseID = d.Proxy.Address(), c.id
	}
	d.Forget() // what the client of the case before tried
	ctx, cancel := d.untilThen(ctx)
	defer cancel()
	made := "NewClient with " + cmp.Or(kind, "no credential")
	giveUp := func(why string, err error) {
		o.astray = d.astray(t, err)
		if why != "" {
			o.broken = why
			d.missed[tried{c.op, kind}] = c.id
		}
	}
	var client C
	err, ended, why := d.await(ctx, cancel, t, func() (err error) {
		client, err = d.suite.NewClient(endpoint)
		return err
	})
	if _, isPanic := errors.AsType[panicked](err); err != nil && ended && why == "" && !isPanic && refusedAtOnce(c, t.seen()) {
		o.err, o.calls, o.atOnce = err, t.seen(), true
		o.past, o.lost = t.past.Load(), t.lost.Load()
		return o, nil
	}
	if err != nil || !ended || why != "" { // the other kinds of auth can work
		o.broken = made + ": " + said.Error(err)
		if p, isPanic := errors.AsType[panicked](err); isPanic {
			o.broken = made + " panics: " + said.Value(p.with)
		} else if !ended {
			o.broken = made + " does not end in time"
		}
		giveUp(why, err)
		return o, nil
	}
	caller, read := &caller{sent: t.seen, held: o.state, before: d.got}, map[string]*asked{} // of this case only: a binding that hangs goes on beside the next one
	known := map[string]map[string]bool{}
	for op, names := range d.used {
		known[op] = maps.Clone(names)
	}
	var withoutLibrary atomic.Bool
	caller.reads = func(op, name string) bool { return known[op][name] }
	caller.raw = func(ctx context.Context, op string, params map[string]any) (Output, error) {
		return caller.as(ctx, kind, op, params)
	}
	caller.as = func(ctx context.Context, kind, op string, params map[string]any) (Output, error) {
		scoped, _ := d.folder.Scope.Operation(op)
		withoutLibrary.Store(true)
		return d.raw(ctx, t, signedFor(d.auth[kind], c.region), scoped, params)
	}
	caller.in = func(ctx context.Context, region, op string, params map[string]any) (Output, error) {
		scoped, _ := d.folder.Scope.Operation(op)
		withoutLibrary.Store(true)
		return d.raw(ctx, t, signedFor(d.auth[kind], region), scoped, params)
	}
	document := func(ctx context.Context, op, text string, value func(string) (any, bool)) (Output, error) {
		scoped, _ := d.folder.Scope.Operation(op)
		withoutLibrary.Store(true)
		asked, err := d.graphs[scoped.Spec].Document(op, text, value)
		if err != nil {
			return Output{}, ownError(err.Error())
		}
		return d.signedIn(ctx, t, d.auth[kind], scoped, func(auth Auth) (Output, error) { return d.ask(ctx, t, auth, scoped, asked) })
	}
	caller.open = func(ctx context.Context, first *http.Request, address *url.URL) error {
		return d.open(ctx, t, first, address)
	}
	caller.token = func(ctx context.Context) (string, error) { return d.clientToken(ctx, t, d.auth[kind]) }
	caller.with = func(ctx context.Context, op string, params map[string]any, token string) error {
		scoped, _ := d.folder.Scope.Operation(op)
		auth := d.auth[kind] // with a key beside the token, where the vendor wants both
		auth.Token = token
		if d.protos[scoped.Spec] != nil {
			_, err := d.rpc(ctx, t, auth, scoped, params)
			return err
		}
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
		in := Input{params: params, asked: read[op], names: d.names(op),
			raw: func(ctx context.Context, params map[string]any) (Output, error) { return caller.raw(ctx, op, params) }}
		if scoped, _ := d.folder.Scope.Operation(op); d.graphs[scoped.Spec] != nil {
			in.document = func(ctx context.Context, text string, value func(string) (any, bool)) (Output, error) {
				return document(ctx, op, text, value)
			}
		}
		out, err := d.suite.Bindings[op](endpoint.Context(ctx), client, in)
		caller.outputs = append(caller.outputs, out)
		return out, err
	}
	o.err, ended, why = d.await(ctx, cancel, t, func() error { return c.run(ctx, caller) })
	o.hangs = !ended || ctx.Err() != nil
	o.calls = t.seen()
	giveUp(why, o.err)
	if ended {
		o.closing = d.closed(client)
	}
	o.past = t.past.Load()
	o.lost = t.lost.Load()
	if !o.hangs { // or else the case still writes them
		o.outputs, o.raw = caller.outputs, withoutLibrary.Load()
		d.got = append(d.got, caller.got...)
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
	if codec := d.spec(op); codec != nil {
		for _, p := range codec.Params(id) {
			out = append(out, p.Name)
		}
	}
	return out
}

// kinds are the kinds of auth of the scope. One that has none yet, because the token exchange of its App is
// another issue's work, is tried with the emulator's own token. One whose vendor wants no credential has the kind "".
func (d *driver[C]) kinds() []string {
	if d.folder.SignIn.None {
		return []string{""}
	}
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
	case ownError, statusError, answerErrors, stopped, panicked, whyNot:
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
	c := d.spec(op)
	if c == nil {
		return nil
	}
	var out []testCase
	for _, file := range d.files {
		written, ok := file.Operations[op.ID]
		if !ok {
			continue // casesOf says it of cases.yaml
		}
		wrong := c.Misfit(op.ID, written.Params)
		for _, nothing := range written.NotFound {
			for _, one := range c.Misfit(op.ID, d.notFound(op, written.Params, nothing)) {
				if !slices.Contains(wrong, one) && !slices.Contains(wrong, "in notFound, "+one) {
					wrong = append(wrong, "in notFound, "+one)
				}
			}
		}
		for _, code := range statusesOf(written.Answers) {
			for _, params := range written.Answers[code] {
				for _, one := range c.Misfit(op.ID, params) {
					if !slices.Contains(wrong, one) && !slices.Contains(wrong, "in answers, "+one) {
						wrong = append(wrong, "in answers, "+one)
					}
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
		from := len(out)
		written, ok := file.Operations[op.ID]
		if !ok {
			if file.name == "" {
				out = append(out, testCase{id: op.ID + "/valid", op: op.ID, fails: "cases.yaml does not have the operation"})
			}
			continue
		}
		name := func(kind string) string { return strings.TrimSuffix(op.ID+"/"+kind+"/"+file.name, "/") }
		for _, kind := range d.kinds() {
			if written.Expect != nil || len(written.Answers) == 0 {
				out = append(out, d.valid(op, name(strings.TrimSuffix("valid/"+kind, "/")), kind, written))
			}
		}
		out = append(out, d.answerCases(op, name, written)...)
		for i, nothing := range written.NotFound {
			id := name("error/404")
			if d.graphs[op.Spec] != nil {
				id = name("error/not-found")
			}
			if i > 0 {
				id += "#" + strconv.Itoa(i+1)
			}
			if d.graphs[op.Spec] != nil {
				out = append(out, d.nothingThere(op, id, merged(written.Params, nothing)))
				continue
			}
			out = append(out, d.refused(op, id, http.StatusNotFound, d.notFound(op, written.Params, nothing), nil, false))
		}
		if op.Pagination != contract.PaginationNone && (file.name == "" || written.Paginate != nil) {
			out = append(out, d.paginated(op, name("paginated"), written))
		}
		for i := range out[from:] {
			out[from+i].region = file.region()
		}
		if file.name != "" {
			continue // the rest does not depend on the parameters
		}
		if c := d.spec(op); c != nil {
			out = append(out, d.parameterCases(c, op, written.Params)...)
		}
		if !d.folder.SignIn.None {
			out = append(out, d.refused(op, op.ID+"/error/401", http.StatusUnauthorized, written.Params, nil, true))
		}
		out = append(out, d.statusCases(op, written)...)
		if d.graphs[op.Spec] != nil {
			out = append(out, d.errorsPlayed(op, written.Params))
		}
		for _, fault := range d.scopeFaults(op.ID) {
			out = append(out, testCase{id: op.ID + "/fault/" + fault.Kind, op: op.ID, faults: []contract.Fault{fault},
				run: func(ctx context.Context, c *caller) error { _, err := c.call(ctx, op.ID, written.Params); return err },
				judge: func(o *outcome) string {
					return recovered(o, op.ID, func(status int) bool { return d.leadsTo(op.ID, written.Params, status, d.kinds()[0]) })
				}})
		}
	}
	out = append(out, d.effectCases(op)...)
	out = append(out, d.regionCases(op)...)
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

// notFound is a request for something that is not there.
func (d *driver[C]) notFound(op contract.ScopeOperation, params, nothing map[string]any) map[string]any {
	out := merged(params, nothing)
	if c := d.protos[op.Spec]; c != nil {
		for _, p := range c.Params(op.ID) {
			if value, there := nothing[p.Name]; there {
				out = with(out, p, value)
			}
		}
	}
	return out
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
	if reason := wrongRecord(o); reason != "" {
		return reason
	}
	if records, _ := o.of(op); len(records) == 0 {
		return "the client made no call of the operation: " + others(o, op)
	}
	return ""
}

func wrongRecord(o *outcome) string {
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
	return ""
}

// notesOf says what no case looks at that shows a right answer of an operation.
func (d *driver[C]) notesOf(op contract.ScopeOperation, kind string) (notes []string) {
	if kind == contract.AuthBasic && d.folder.SignIn.Basic.IsSigned() {
		notes = append(notes, "nothing checked the signature of the request")
	}
	if len(d.folder.Scope.AuthPending) > 0 {
		notes = append(notes, "the scope has no kind of auth yet, so the emulator's own token was used")
	}
	if codec := d.spec(op); codec != nil {
		if untried := d.untried(codec, op); len(untried) > 0 {
			notes = append(notes, "no value was tried for "+strings.Join(untried, ", "))
		}
	}
	return notes
}

func (d *driver[C]) valid(op contract.ScopeOperation, id, kind string, written contract.OperationCases) testCase {
	c := testCase{id: id, op: op.ID, auth: kind, notes: d.notesOf(op, kind)}
	var read whole
	c.run = func(ctx context.Context, c *caller) (err error) {
		read, err = d.readWhole(ctx, c, op, written)
		c.keep(op.ID, written.Params, kind, 0)
		return err
	}
	if g := d.graphs[op.Spec]; g != nil && g.Needs(op.ID) && !slices.ContainsFunc(d.files, func(f caseFile) bool { return len(f.Operations[op.ID].NotFound) > 0 }) {
		c.notes = append(c.notes, "without notFound in cases.yaml the resolver is never asked for something that is not there")
	}
	c.judge = func(o *outcome) string {
		if reason := allOK(o, op.ID); reason != "" {
			return reason
		}
		if o.err != nil {
			return "the client has an error: " + errorText(o.err)
		}
		_, calls := o.of(op.ID)
		if last := calls[len(calls)-1]; last.failed() {
			return "the client takes " + last.what() + " for an answer"
		}
		if written.Expect == nil {
			missing := "cases.yaml has no expect, so nothing shows that the answer is right"
			if c := d.codecs[op.Spec]; c != nil {
				if statuses, ok := c.SaysByStatus(op.ID); ok {
					missing += ". No good answer of the operation has a body: answers says in its place which parameters lead to " + strings.Trim(strings.ReplaceAll(fmt.Sprint(statuses), " ", " and which to "), "[]")
				}
			}
			if op.Use == contract.UseRead {
				return missing
			}
			o.notes = append(o.notes, missing)
		}
		if read.wrong != "" {
			return read.wrong
		}
		if read.note != "" {
			o.notes = append(o.notes, read.note)
		}
		if read.pages == nil {
			read.pages = calls[len(calls)-1:]
		}
		return d.compare(op, written.Expect, o, read.pages, o.outputs)
	}
	return c
}

// refused is a case that has to end with an error of the vendor, and with one of the client.
func (d *driver[C]) refused(op contract.ScopeOperation, id string, status int, params map[string]any, faults []contract.Fault, bad bool) testCase {
	return testCase{id: id, op: op.ID, bad: bad, faults: faults, refuses: true,
		run: func(ctx context.Context, c *caller) error { _, err := c.call(ctx, op.ID, params); return err },
		judge: func(o *outcome) string {
			_, calls := o.of(op.ID)
			if o.atOnce && op.Use != contract.UseAuth { // a token is no binding's
				o.notes = append(o.notes, failsAtOnce)
			}
			if o.atOnce && len(calls) == 0 {
				return wrongRecord(o)
			}
			planned := bad && d.takesJWTsOnly() && len(calls) > 0 // the finding for what stands in the place of the JWT
			if reason := allOK(o, op.ID); reason != "" && !planned {
				if d.spec(op) != nil && !d.spec(op).Declares(op.ID, status) {
					reason += fmt.Sprintf(". Neither the specification nor the plan has %d for %s: when the vendor answers so, add it to the errors of the operation in the plan, with errorDocs", status, op.ID)
				}
				return reason
			}
			last := calls[len(calls)-1]
			switch {
			case last.status != status:
				return fmt.Sprintf("the answer has the status %d", last.status)
			case o.err == nil && d.isAnswer(op.ID, status):
				return ""
			case o.err == nil:
				return fmt.Sprintf("the client takes the status %d for an answer", status) + d.wayToList(op, status)
			}
			return wrongCode(o, last, status)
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
	var alone atomic.Bool // the client asks for no token
	switch kind {
	case contract.AuthOAuth2:
		notes = nil // RFC 6749 says what they are, and the proxy looks at them in every case
	case contract.AuthJWTBearer: // and RFC 7523
		notes, call = nil, d.exchanged(other, params, &alone)
	}
	out := []testCase{{id: op.ID + "/valid/" + kind, op: op.ID, auth: kind, run: call, notes: notes, judge: func(o *outcome) string {
		if reason := allOK(o, op.ID); reason != "" {
			return reason
		}
		if o.err != nil {
			return "the client has an error: " + errorText(o.err)
		}
		if alone.Load() {
			o.notes = append(o.notes, "the client signs its calls and asks for no token, so the exchange was made without it")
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
