package conformance

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

// statusCases has a case for every error that the operation is documented to give and that no other case
// brings about.
func (d *driver[C]) statusCases(op contract.ScopeOperation, written contract.OperationCases) []testCase {
	var out []testCase
	for _, status := range d.errorsOf(op) {
		if status == http.StatusUnauthorized || status == http.StatusNotFound && len(written.NotFound) > 0 || d.isAsked(op.ID, status) {
			continue
		}
		cases := d.playedCases(op, status, written.Params)
		for i := range cases {
			if status != http.StatusNotFound {
				break
			}
			judge := cases[i].judge
			cases[i].judge = func(o *outcome) string {
				switch {
				case !d.isAnswer(op.ID, status):
					o.notes = append(o.notes, "the 404 was played: without notFound in cases.yaml the handler is never asked for something that is not there")
				case !slices.ContainsFunc(d.kinds(), func(kind string) bool { return d.leadsTo(op.ID, written.Params, status, kind) }): // or else the handler gave it too
					o.notes = append(o.notes, "the 404 was played: no parameter leads to it, so the handler was not asked for it")
				}
				return judge(o)
			}
		}
		out = append(out, cases...)
	}
	return out
}

// playedCases play a status as a fault. AWS can have several errors for one, and then each has a case.
func (d *driver[C]) playedCases(op contract.ScopeOperation, status int, params map[string]any) (out []testCase) {
	id, codes := op.ID+"/error/"+strconv.Itoa(status), []string{""}
	if c := d.aws[op.Spec]; c != nil {
		if codes = c.Codes(op.ID, status); len(codes) == 0 {
			return []testCase{{id: id, op: op.ID, run: func(context.Context, *caller) error { return nil }, judge: func(*outcome) string {
				return fmt.Sprintf("the plan has the status %d for %s, and the model has no error of it that means this: correct errors of the operation in the plan", status, op.ID)
			}}}
		}
	}
	for _, code := range codes {
		one := id
		if code != "" {
			one += "/" + code
		}
		out = append(out, d.refused(op, one, status, params, []contract.Fault{{Kind: "status", Op: op.ID, Status: status, Code: code}}, false))
	}
	return out
}

func (d *driver[C]) errorsOf(op contract.ScopeOperation) []int {
	list := slices.Clone(op.Errors)
	if c := d.spec(op); c != nil {
		list = append(list, c.Errors(op.ID)...)
	}
	slices.Sort(list)
	return slices.Compact(list)
}

// scopeFaults are the failures that the scope lists, short enough to wait for.
func (d *driver[C]) scopeFaults(op string) []contract.Fault {
	scoped, _ := d.folder.Scope.Operation(op)
	var out []contract.Fault
	for _, kind := range d.folder.Scope.Faults {
		switch kind {
		case contract.FaultRateLimit:
			out = append(out, contract.Fault{Kind: kind, Op: op, Times: 1, ResetIn: "1s"})
			if limits := d.folder.Config.RateLimit; limits != nil && limits.Secondary != nil && d.protos[scoped.Spec] == nil && d.aws[scoped.Spec] == nil { // which has a form over HTTP only
				out = append(out, contract.Fault{Kind: "secondary-rate-limit", Op: op, Times: 1, RetryAfter: "1s"})
			}
		case contract.FaultServerError:
			out = append(out, contract.Fault{Kind: kind, Op: op, Times: 1, Status: http.StatusServiceUnavailable})
		}
	}
	return out
}

// parameterCases tries the parameters that params leaves out, and wrong values for all of them.
func (d *driver[C]) parameterCases(codec specification, op contract.ScopeOperation, params map[string]any) []testCase {
	var out []testCase
	for _, p := range codec.Params(op.ID) {
		requests := d.requestsWith(op.ID, p, params)
		// The kit makes the cursors, and the ids are the items'. The case paginated gets both from the pages.
		if !p.Required && len(requests) > 0 && !d.isCursor(op, p.Name) {
			out = append(out, testCase{id: op.ID + "/optional/" + p.Name, op: op.ID,
				run: func(ctx context.Context, c *caller) error {
					var err error
					for _, request := range requests {
						before := len(c.sent())
						if c.reads(op.ID, p.Name) {
							_, err = c.call(ctx, op.ID, request)
							if _, was := d.callWith(op, request, p.Name, callsOf(op.ID, c.sent()[before:])); was {
								continue
							}
						}
						_, err = c.raw(ctx, op.ID, request) // the client library did not send it
					}
					return err // of the last one, for a case in which nothing was sent
				},
				judge: func(o *outcome) string {
					if reason := allOK(o, op.ID); reason != "" {
						return reason
					}
					_, calls := o.of(op.ID)
					for _, request := range requests {
						switch call, was := d.callWith(op, request, p.Name, calls); {
						case !was:
							return fmt.Sprintf("the value %s was never sent: %s", said.Value(request[p.Name]), errorText(o.err))
						case call.failed() && !d.leadsTo(op.ID, request, call.status, d.kinds()[0]) && !d.leadsTo(op.ID, params, call.status, d.kinds()[0]):
							refused := fmt.Sprintf("the value %s is refused with %s", said.Value(request[p.Name]), call.what())
							if d.isAnswer(op.ID, call.status) {
								refused += ". When that is right, answers lists this value under it"
							}
							return refused
						}
					}
					return ""
				}})
		}
		if len(p.Invalid) > 0 {
			out = append(out, testCase{id: op.ID + "/invalid/" + p.Name, op: op.ID,
				run: func(ctx context.Context, c *caller) error {
					var err error
					for _, value := range p.Invalid {
						_, failed := c.raw(ctx, op.ID, with(params, p, value))
						if err == nil && !isAnswer(failed) { // which is what the case is for
							err = failed // the first one says why, and the others mostly say the same
						}
					}
					return err
				},
				judge: func(o *outcome) string { return d.invalid(op, p, o) }})
		}
	}
	return out
}

// with gives a request another value for a parameter, which takes the place of another member of its oneof.
func with(params map[string]any, p codec.Param, value any) map[string]any {
	out := merged(params, map[string]any{p.Name: value})
	maps.DeleteFunc(out, func(name string, _ any) bool { return slices.Contains(p.Or, name) })
	return out
}

// requestsWith gives the requests to try a parameter with: one for each value that the specification shows, and
// those that a case has. A text or an id is only a case's, because one that is made up names nothing, and it
// stays with the other parameters of its case, for the same reason.
func (d *driver[C]) requestsWith(op string, p openapi.Param, params map[string]any) []map[string]any {
	var out []map[string]any
	for _, value := range p.Valid {
		out = append(out, with(params, p, value))
	}
	for _, file := range d.near() {
		value, there := file.Operations[op].Params[p.Name]
		if there && !slices.ContainsFunc(p.Valid, func(v any) bool { return equalValue(v, value) }) {
			out = append(out, file.Operations[op].Params)
		}
	}
	return out
}

// isUnchecked tells whether cases.yaml lists a parameter as unchecked.
func (d *driver[C]) isUnchecked(op, name string) bool {
	return slices.ContainsFunc(d.files, func(f caseFile) bool { _, there := f.Operations[op].Unchecked[name]; return there })
}

// untried lists what no case gives a value for, and that nothing else in the result tells of.
func (d *driver[C]) untried(codec specification, op contract.ScopeOperation) []string {
	out := slices.DeleteFunc(codec.Untried(op.ID), func(at string) bool {
		name, isQuery := strings.CutPrefix(at, "query/")
		written := slices.ContainsFunc(d.files, func(f caseFile) bool { return f.Operations[op.ID].Has(name) })
		return isQuery && (written || d.isPage(op, name) || d.isUnchecked(op.ID, name))
	})
	if d.codecs[op.Spec] == nil || d.aws[op.Spec] != nil {
		for i := range out {
			out[i] = strings.TrimPrefix(out[i], "query/") // an argument, or a field of a message, is in no query of an address
		}
	}
	return out
}

// sender is a specification whose parameters stand in the body of a request.
type sender interface {
	Sent(op string, req *codec.Request, name string) (value any, was bool)
}

// callWith finds the call in which a parameter is as a request has to have it: the one that was taken when there is one.
func (d *driver[C]) callWith(op contract.ScopeOperation, request map[string]any, name string, calls []exchange) (found exchange, was bool) {
	c := d.spec(op)
	built, err := c.Build(op.ID, request)
	if err != nil {
		return exchange{}, false
	}
	want, err := url.ParseQuery(built.RawQuery)
	if err != nil {
		return exchange{}, false
	}
	has := func(call exchange) bool { return slices.Equal(call.query[name], want[name]) }
	if s, ok := c.(sender); ok {
		value, _ := s.Sent(op.ID, built, name)
		has = func(call exchange) bool {
			if call.request == nil { // the proxy refused it
				return false
			}
			sent, was := s.Sent(op.ID, call.request, name)
			return was && equalValue(sent, value)
		}
	}
	for _, call := range calls {
		if has(call) && (!was || call.status < found.status || found.failed() && !call.failed()) {
			found, was = call, true
		}
	}
	return found, was
}

// callsOf leaves out the calls of other operations: a client can ask for the details of what it lists.
func callsOf(op string, calls []exchange) []exchange {
	return slices.DeleteFunc(calls, func(call exchange) bool { return call.op != op })
}

// recovered wants of a client that met a failure what a plugin needs: an answer in the end, or an error. One
// that takes the failure for an answer makes evidence out of nothing. isListed says which statuses are the answer to the
// request, when the emulator was not told to give them.
func recovered(o *outcome, op string, isListed func(status int) bool) string {
	if reason := allOK(o, op); reason != "" {
		return reason
	}
	records, calls := o.of(op)
	last, answer := calls[len(calls)-1], records[len(records)-1].Response
	if isPlayed := answer == nil || answer.Fault; !isPlayed && isListed != nil && isListed(last.status) {
		return ""
	}
	if last.failed() && o.err == nil {
		return "the client takes " + last.what() + " for an answer"
	}
	return ""
}

// isPage tells whether the case paginated shows what a parameter does: its size, and the one that leads to the
// next page. Where a list has two of those, the other one is a parameter as any.
func (d *driver[C]) isPage(op contract.ScopeOperation, name string) bool {
	return name != "" && slices.ContainsFunc(d.pagings(op), func(p openapi.Paging) bool { return name == p.Name() || name == p.Size })
}

// isCursor tells whether a parameter holds what the page before gave.
func (d *driver[C]) isCursor(op contract.ScopeOperation, name string) bool {
	return slices.ContainsFunc(d.pagings(op), func(p openapi.Paging) bool { return name == p.Cursor || name == p.LastID })
}

// pagings are the ways through the lists of an operation that its cases go through page by page.
func (d *driver[C]) pagings(op contract.ScopeOperation) []openapi.Paging {
	if d.graphs[op.Spec] == nil {
		return []openapi.Paging{d.pagingOf(op, nil)}
	}
	var out []openapi.Paging
	for _, file := range d.files {
		if written := file.Operations[op.ID]; written.Paginate != nil {
			out = append(out, d.pagingOf(op, pageExpect(written)))
		}
	}
	return out
}

// effectCases show for the parameters of the written cases that the emulator looks at them: that an answer has other
// objects with another value, or, for an optional one, without it. An emulator that takes a filter, or the name of an
// organization, and ignores it breaks no specification. One pair of calls that shows it is enough: beside other
// filters the same parameter can change nothing. An error without the parameter shows nothing of its value. A
// parameter that is listed as unchecked is written only to have a value that is right.
func (d *driver[C]) effectCases(op contract.ScopeOperation) []testCase {
	codec := d.spec(op)
	if codec == nil {
		return nil
	}
	var out []testCase
	for _, p := range codec.Params(op.ID) {
		if d.isPage(op, p.Name) || d.isUnchecked(op.ID, p.Name) || d.namesNothing(op.ID, p.Name) {
			continue
		}
		pairs, other := d.withAnother(op.ID, p.Name), "with another "+p.Name
		complete := len(pairs) // the pairs after these have a request without the parameter
		if !p.Required {
			pairs, other = append(pairs, d.withoutIt(op.ID, p.Name)...), "without "+p.Name
		}
		if len(pairs) == 0 {
			continue
		}
		var spans [][2]int // of the two calls of each pair, among all that the client made
		var errs []error
		reasons := make([]string, len(pairs)) // why a pair shows nothing
		out = append(out, testCase{id: op.ID + "/effect/" + p.Name, op: op.ID,
			run: func(ctx context.Context, c *caller) error {
				call := func(params map[string]any) (exchange, error) {
					from := len(c.sent())
					out, err := c.call(ctx, op.ID, params)
					spans, errs = append(spans, [2]int{from, len(c.sent())}), append(errs, err)
					if calls := callsOf(op.ID, c.sent()[from:]); len(calls) > 0 {
						last := calls[len(calls)-1]
						last.given = out.Next
						return last, err
					}
					return exchange{}, cmp.Or(err, errNoCall)
				}
				for i, pair := range pairs {
					a, errA := call(pair[0].Params)
					b, errB := call(pair[1].Params)
					if errA != nil || errB != nil || a.failed() || b.failed() {
						continue // the judge sees what it was
					}
					for side, answer := range []exchange{a, b} {
						pair[side].Expect = d.placed(op, answer.status, pair[side].Expect)
					}
					made := len(spans)
					reason, err := effect(p.Name, other, func(side int, again bool) ([]any, error) {
						answer := [2]exchange{a, b}[side]
						if again {
							var err error
							if answer, err = call(pair[side].Params); err != nil {
								return nil, ownError(errorText(err))
							}
						}
						return d.objects(op, pair[side].Expect, answer)
					})
					if err == nil && reason != "" && (d.leadsOn(op, pair[0].Expect, a) || d.leadsOn(op, pair[1].Expect, b)) {
						// What differs can be behind the first page.
						reason, err = effect(p.Name, other, func(side int, _ bool) ([]any, error) {
							return d.wholeList(op, pair[side], len(c.held[pair[side].Expect.Resource]), call)
						})
					}
					spans, errs = spans[:made], errs[:made]
					if reasons[i] = reason; err != nil {
						reasons[i] = err.Error()
					} else if reason == "" { // one pair that shows it is enough
						return nil
					}
				}
				return nil
			},
			judge: func(o *outcome) string {
				if reason := allOK(o, op.ID); reason != "" {
					return reason
				}
				reason := ""
				for i, span := range spans {
					last, called := lastCall(o, op.ID, span[0], span[1])
					switch {
					case !called:
						return fmt.Sprintf("the client did not make every call: %s", errorText(errs[i]))
					case last.failed() && errs[i] == nil && !d.isAnswer(op.ID, last.status):
						return "the client takes " + last.what() + " for an answer"
					case last.refused() && i%2 == 1 && i/2 >= complete:
						// the vendor wants the parameter, or another one in its place
						if i/2 == 0 { // no other pair says more
							reason = "without " + p.Name + " the answer is an error, which shows that it has to be there and not that its value has an effect: " + d.wayOut(codec, op.ID, p.Name)
						}
					case last.failed() && errs[i] == nil:
						return "the client takes " + last.what() + " for an answer"
					case errs[i] != nil:
						return "the client has an error: " + errorText(errs[i])
					case i%2 == 1:
						if reason = reasons[i/2]; reason == "" {
							return ""
						}
					}
				}
				return reason
			}})
	}
	return out
}

var errNoCall error = ownError("the client made no call")

// withoutIt pairs each written request that has a parameter with the same one without it.
func (d *driver[C]) withoutIt(op, name string) [][2]contract.OperationCases {
	var out [][2]contract.OperationCases
	for _, file := range d.near() {
		written := file.Operations[op]
		if _, there := written.Params[name]; there && written.Expect != nil {
			without := maps.Clone(written.Params)
			delete(without, name)
			out = append(out, [2]contract.OperationCases{written, {Params: without, Expect: written.Expect}})
		}
	}
	return out
}

// withAnother pairs the written requests that have two values of a parameter, and that expect two
// things. In everything else they agree, or else that could make the difference, an optional filter too.
func (d *driver[C]) withAnother(op, name string) [][2]contract.OperationCases {
	var out [][2]contract.OperationCases
	files := d.near()
	for i, file := range files {
		a := file.Operations[op]
		for _, other := range files[:i] {
			b := other.Operations[op]
			if a.Expect == nil || b.Expect == nil || a.Expect.Empty && b.Expect.Empty || reflect.DeepEqual(a.Expect, b.Expect) {
				continue
			}
			if changed := differ(a.Params, b.Params); len(changed) == 1 && changed[0] == name {
				out = append(out, [2]contract.OperationCases{b, a})
			}
		}
	}
	return out
}

// namesNothing tells whether a case asks for something that is not there by one parameter alone. Its answer 404
// shows that the emulator looks at that one. So do two statuses under answers whose parameters differ in it alone.
func (d *driver[C]) namesNothing(op, name string) bool {
	return slices.ContainsFunc(d.kinds(), func(kind string) bool { return d.namesNothingWith(op, name, kind) })
}

// namesNothingWith is that with one kind of credential: two requests show something when they differ in nothing else.
func (d *driver[C]) namesNothingWith(op, name, kind string) bool {
	return slices.ContainsFunc(d.files, func(f caseFile) bool {
		written := f.Operations[op]
		byStatus := map[string][]map[string]any{}
		for code, list := range written.Answers {
			status, _ := strconv.Atoi(code)
			byStatus[code] = slices.DeleteFunc(slices.Clone(list), func(one map[string]any) bool { return !d.leadsTo(op, one, status, kind) })
		}
		if written.Expect != nil || len(written.Answers) == 0 { // or else params is one of these
			byStatus["valid"] = []map[string]any{written.Params}
		}
		for _, one := range written.NotFound {
			byStatus["404"] = append(byStatus["404"], merged(written.Params, one))
		}
		for code, list := range byStatus {
			for other, others := range byStatus {
				for _, a := range list {
					if code < other && slices.ContainsFunc(others, func(b map[string]any) bool { return slices.Equal(differ(a, b), []string{name}) }) {
						return true
					}
				}
			}
		}
		return false
	})
}

// differ names the parameters that two requests do not have in common.
func differ(a, b map[string]any) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(merged(a, b))) {
		x, inA := a[name]
		if y, inB := b[name]; inA != inB || !equalValue(x, y) {
			out = append(out, name)
		}
	}
	return out
}

// wayOut says what to write for a parameter whose effect nothing shows, and for the required ones of the operation of which
// the same is true, ready to copy.
func (d *driver[C]) wayOut(codec specification, op, name string) string {
	written := d.files[0].Operations[op]
	var list []map[string]any
	for _, p := range codec.Params(op) {
		if p.Name == name || p.Required && !d.isShown(op, p.Name) && !d.isUnchecked(op, p.Name) {
			list = append(list, map[string]any{p.Name: madeUp(p.Name, written.Params[p.Name])})
		}
	}
	line, err := json.Marshal(list) // which is YAML too
	if err != nil {
		line = []byte("[{" + name + ": ...}]")
	}
	beside := ""
	if len(written.NotFound) > 0 {
		beside = ", beside what notFound has"
	}
	return fmt.Sprintf("only one %s was tried, so an emulator that ignores it would pass. Either cases.yaml gets, for %s, a value that names nothing%s: notFound: %s, or a case in cases/ has another %s, everything else as it is, and another expect, or it is listed under unchecked with the reason",
		name, op, beside, line, name)
}

// madeUp makes a value that is likely to name nothing, of the kind that the written one has.
func madeUp(name string, like any) any {
	switch v := like.(type) {
	case json.Number:
		return 2147483646
	case string:
		if strings.Trim(v, "0123456789") == "" && v != "" {
			return "2147483646"
		}
		if uuidShape.MatchString(v) {
			return "00000000-0000-4000-8000-000000000000"
		}
	}
	return "no-such-" + strings.ToLower(strings.ReplaceAll(name, "_", "-"))
}

var uuidShape = regexp.MustCompile(`^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$`)

// isShown tells whether something shows the effect of a required parameter.
func (d *driver[C]) isShown(op, name string) bool {
	return d.namesNothing(op, name) || len(d.withAnother(op, name)) > 0
}

// lastCall is the last one of an operation among some of the calls.
func lastCall(o *outcome, op string, start, end int) (last exchange, called bool) {
	for i := start; i < min(end, len(o.calls)); i++ {
		if o.calls[i].op == op {
			last, called = o.calls[i], true
		}
	}
	return last, called
}

// effects looks, after the run, at every parameter. A required one, and an optional one that a binding reads, need
// a case that shows their effect, or a line under unchecked; missing has a failure for each that has neither. unused has those that no
// binding reads, by operation: that is no failure, and the reader is told.
func (d *driver[C]) effects() (missing []contract.CaseResult, unchecked []contract.UncheckedParam, unused map[string][]string) {
	unchecked, unused = []contract.UncheckedParam{}, map[string][]string{}
	for _, op := range d.folder.Scope.Operations {
		codec := d.spec(op)
		if codec == nil || d.untriedOps[op.ID] {
			continue
		}
		fail := func(name, reason string) {
			missing = append(missing, contract.CaseResult{ID: op.ID + "/effect/" + name, Op: op.ID, Result: failed, Verdicts: []contract.Verdict{}, Seqs: []int{}, Reason: reason})
		}
		listed := map[string]string{}
		shown := map[string]bool{}
		for _, file := range d.files {
			written := file.Operations[op.ID]
			maps.Copy(listed, written.Unchecked)
			for name := range written.Params {
				shown[name] = shown[name] || written.Expect != nil
			}
		}
		for _, p := range codec.Params(op.ID) {
			reason, isListed := listed[p.Name]
			delete(listed, p.Name)
			switch {
			case d.isPage(op, p.Name):
				if isListed {
					fail(p.Name, "it is listed as unchecked, and other cases check it")
				}
			case isListed:
				unchecked = append(unchecked, contract.UncheckedParam{Op: op.ID, Param: p.Name, Reason: reason})
			case p.Required:
				if d.suite.Bindings[op.ID] != nil && !d.isShown(op.ID, p.Name) {
					fail(p.Name, d.wayOut(codec, op.ID, p.Name))
				}
			case shown[p.Name] || d.namesNothing(op.ID, p.Name):
			case !d.used[op.ID][p.Name]:
				if d.suite.Bindings[op.ID] != nil {
					unused[op.ID] = append(unused[op.ID], p.Name)
				}
			default:
				fail(p.Name, "the binding reads it, and no case with an expect shows its effect: give it a value in the params of a case, or list it under unchecked with the reason")
			}
		}
		if reason, isListed := listed[contract.SignedRegion]; isListed && d.aws[op.Spec] != nil {
			unchecked = append(unchecked, contract.UncheckedParam{Op: op.ID, Param: contract.SignedRegion, Reason: reason})
			delete(listed, contract.SignedRegion)
		}
		for _, name := range slices.Sorted(maps.Keys(listed)) {
			fail(name, "it is listed as unchecked, and the operation has no such parameter")
		}
	}
	return missing, unchecked, unused
}

// invalid wants a violation of the request, for the parameter and nothing else, and an error of the
// vendor. Which status that has is judged only where the vendor says it.
func (d *driver[C]) invalid(op contract.ScopeOperation, p openapi.Param, o *outcome) string {
	var records []*contract.Record // without those of a token exchange
	for _, r := range o.records {
		if r.Op == op.ID {
			records = append(records, r)
		}
	}
	if len(records) != len(p.Invalid) {
		return fmt.Sprintf("%d of %d calls of the operation were made: %s", len(records), len(p.Invalid), others(o, op.ID))
	}
	for _, r := range records {
		if r.Verdict != contract.RequestViolation {
			return fmt.Sprintf("record %d: the verdict is %s %s", r.Seq, r.Verdict, r.Error)
		}
		for _, f := range r.Findings {
			if !d.planned(r, f) || f.Kind == contract.ReqParamInvalid && f.At != p.In+"/"+p.Name {
				return fmt.Sprintf("record %d: %s at %s: %s", r.Seq, f.Kind, f.At, f.Rule)
			}
		}
		if d.graphs[op.Spec] != nil {
			if reason := invalidAnswer(r); reason != "" {
				return reason
			}
			continue
		}
		if r.Response == nil || r.Response.Status/100 != 4 {
			return fmt.Sprintf("record %d: the emulator takes a value that the specification forbids", r.Seq)
		}
	}
	return ""
}

// others says what became of the calls in a case that are of no operation, or of another one than it is about.
func others(o *outcome, op string) string {
	var out []string
	if o.past {
		out = append(out, "calls came past e.Transport, which a client over REST needs in its http.Client: for Google's libraries by option.WithHTTPClient, and then it signs in by itself")
	}
	for _, r := range o.records {
		if what := fmt.Sprintf("%s %s ended as %s", r.Request.Method, r.Request.Path, cmp.Or(string(r.Verdict), r.Error)); r.Op != op && !slices.Contains(out, what) {
			out = append(out, what)
		}
	}
	switch {
	case o.err != nil:
		out = append(out, "the client has an error: "+errorText(o.err))
	case len(out) == 0:
		return "the client sent nothing else either, and has no error"
	}
	return strings.Join(out, "; ")
}

// planned tells whether a case was made for a finding.
func (d *driver[C]) planned(r *contract.Record, f contract.Finding) bool {
	if r.Case == unsignedCase(r.Op) {
		return f.Kind == contract.ReqAuthShape && f.At == "header/authorization"
	}
	if d.takesJWTsOnly() && r.Case == r.Op+"/error/401" {
		return f.Kind == contract.ReqAuthShape && f.At == "header/authorization"
	}
	if op, _ := d.folder.Scope.Operation(r.Op); d.protos[op.Spec] != nil || d.aws[op.Spec] != nil {
		return isInvalid(r, f)
	}
	return strings.HasPrefix(r.Case, r.Op+"/invalid/") && (f.Kind == contract.ReqParamInvalid || f.Kind == contract.ReqVariableInvalid)
}
