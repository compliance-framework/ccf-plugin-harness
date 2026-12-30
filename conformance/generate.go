package conformance

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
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
		if status == http.StatusUnauthorized || status == http.StatusNotFound && len(written.NotFound) > 0 {
			continue
		}
		c := d.refused(op, op.ID+"/error/"+strconv.Itoa(status), status, written.Params, []contract.Fault{{Kind: "status", Op: op.ID, Status: status}}, false)
		if status == http.StatusNotFound {
			c.notes = append(c.notes, "the 404 was played: without notFound in cases.yaml the handler is never asked for something that is not there")
		}
		out = append(out, c)
	}
	return out
}

func (d *driver[C]) errorsOf(op contract.ScopeOperation) []int {
	list := slices.Clone(op.Errors)
	if c := d.codecs[op.Spec]; c != nil {
		list = append(list, c.Errors(op.ID)...)
	}
	slices.Sort(list)
	return slices.Compact(list)
}

// scopeFaults are the failures that the scope lists, short enough to wait for.
func (d *driver[C]) scopeFaults(op string) []contract.Fault {
	var out []contract.Fault
	for _, kind := range d.folder.Scope.Faults {
		switch kind {
		case contract.FaultRateLimit:
			out = append(out, contract.Fault{Kind: kind, Op: op, Times: 1, ResetIn: "1s"})
			if limits := d.folder.Config.RateLimit; limits != nil && limits.Secondary != nil {
				out = append(out, contract.Fault{Kind: "secondary-rate-limit", Op: op, Times: 1, RetryAfter: "1s"})
			}
		case contract.FaultServerError:
			out = append(out, contract.Fault{Kind: kind, Op: op, Times: 1, Status: http.StatusServiceUnavailable})
		}
	}
	return out
}

// parameterCases tries the parameters that params leaves out, and wrong values for all of them.
func (d *driver[C]) parameterCases(codec *openapi.Codec, op contract.ScopeOperation, params map[string]any) []testCase {
	var out []testCase
	paging := d.pagingOf(op)
	for _, p := range codec.Params(op.ID) {
		requests := d.requestsWith(op.ID, p, params)
		// The kit makes the cursors, and the ids are the items'. The case paginated gets both from the pages.
		if !p.Required && len(requests) > 0 && p.Name != paging.Cursor && p.Name != paging.LastID {
			out = append(out, testCase{id: op.ID + "/optional/" + p.Name, op: op.ID,
				run: func(ctx context.Context, c *caller) error {
					var err error
					for _, request := range requests {
						before := len(c.sent())
						if c.reads(op.ID, p.Name) {
							_, err = c.call(ctx, op.ID, request)
							if _, was := statusOf(codec, op.ID, request, p.Name, d.callsOf(op, c.sent()[before:])); was {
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
						switch status, was := statusOf(codec, op.ID, request, p.Name, calls); {
						case !was:
							return fmt.Sprintf("the value %s was never sent: %s", said.Value(request[p.Name]), errorText(o.err))
						case status >= http.StatusBadRequest:
							return fmt.Sprintf("the value %s is refused with the status %d", said.Value(request[p.Name]), status)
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
						_, failed := c.raw(ctx, op.ID, merged(params, map[string]any{p.Name: value}))
						if _, isAnswer := errors.AsType[statusError](failed); !isAnswer { // which is what the case is for
							err = errors.Join(err, failed)
						}
					}
					return err
				},
				judge: func(o *outcome) string { return d.invalid(codec, op, p, o) }})
		}
	}
	return out
}

// requestsWith gives the requests to try a parameter with: one for each value that the specification shows, and
// those that a case has. A text or an id is only a case's, because one that is made up names nothing, and it
// stays with the other parameters of its case, for the same reason.
func (d *driver[C]) requestsWith(op string, p openapi.Param, params map[string]any) []map[string]any {
	var out []map[string]any
	for _, value := range p.Valid {
		out = append(out, merged(params, map[string]any{p.Name: value}))
	}
	for _, file := range d.files {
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
func (d *driver[C]) untried(codec *openapi.Codec, op contract.ScopeOperation) []string {
	return slices.DeleteFunc(codec.Untried(op.ID), func(at string) bool {
		name, isQuery := strings.CutPrefix(at, "query/")
		written := slices.ContainsFunc(d.files, func(f caseFile) bool { _, there := f.Operations[op.ID].Params[name]; return there })
		return isQuery && (written || d.isPage(op, name) || d.isUnchecked(op.ID, name))
	})
}

// statusOf finds the call in whose query a parameter is as a request has to have it, and gives its status: the
// one that was taken when there is one.
func statusOf(codec *openapi.Codec, op string, request map[string]any, name string, calls []exchange) (status int, was bool) {
	built, err := codec.Build(op, request)
	if err != nil {
		return 0, false
	}
	want, err := url.ParseQuery(built.RawQuery)
	if err != nil {
		return 0, false
	}
	for _, call := range calls {
		if slices.Equal(call.query[name], want[name]) && (!was || call.status < status) {
			status, was = call.status, true
		}
	}
	return status, was
}

// callsOf leaves out the calls of other operations, while a case runs: a client can ask for the details of what it lists.
func (d *driver[C]) callsOf(op contract.ScopeOperation, calls []exchange) []exchange {
	var out []exchange
	for _, call := range calls {
		route, path := d.routes.Find("", call.sent.URL.EscapedPath())
		if route != nil && route.Codec.Identify(&codec.Request{Method: call.sent.Method, Path: path, RawQuery: call.sent.URL.RawQuery, Header: call.sent.Header}).Op == op.ID {
			out = append(out, call)
		}
	}
	return out
}

// recovered wants of a client that met a failure what a plugin needs: an answer in the end, or an error. One
// that takes the failure for an answer makes evidence out of nothing.
func recovered(o *outcome, op string) string {
	if reason := allOK(o, op); reason != "" {
		return reason
	}
	_, calls := o.of(op)
	if last := calls[len(calls)-1].status; last >= http.StatusBadRequest && o.err == nil {
		return fmt.Sprintf("the client takes the status %d for an answer", last)
	}
	return ""
}

// isPage tells whether the case paginated shows what a parameter does: its size, and the one that leads to the
// next page. Where a list has two of those, the other one is a parameter as any.
func (d *driver[C]) isPage(op contract.ScopeOperation, name string) bool {
	paging := d.pagingOf(op)
	return name != "" && (name == paging.Name() || name == paging.Size)
}

// effectCases show for the parameters of the written cases that the emulator looks at them: that an answer has other
// objects with another value, or, for an optional one, without it. An emulator that takes a filter, or the name of an
// organization, and ignores it breaks no specification. One pair of calls that shows it is enough: beside other
// filters the same parameter can change nothing. An error without the parameter shows nothing of its value. A
// parameter that is listed as unchecked is written only to have a value that is right.
func (d *driver[C]) effectCases(op contract.ScopeOperation) []testCase {
	codec := d.codecs[op.Spec]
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
					_, err := c.call(ctx, op.ID, params)
					spans, errs = append(spans, [2]int{from, len(c.sent())}), append(errs, err)
					if calls := d.callsOf(op, c.sent()[from:]); len(calls) > 0 {
						return calls[len(calls)-1], err
					}
					return exchange{}, cmp.Or(err, errNoCall)
				}
				for i, pair := range pairs {
					a, errA := call(pair[0].Params)
					b, errB := call(pair[1].Params)
					if errA != nil || errB != nil {
						continue // the judge sees what it was
					}
					for side, answer := range []exchange{a, b} {
						pair[side].Expect = d.placed(op, answer.status, pair[side].Expect)
					}
					made := len(spans)
					reason, err := effect(p.Name, other, pair, a.body, b.body, func(side int) ([]byte, error) {
						answer, err := call(pair[side].Params)
						if err != nil {
							err = ownError(errorText(err))
						}
						return answer.body, err
					})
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
					case last.status >= http.StatusBadRequest && errs[i] == nil:
						return fmt.Sprintf("the client takes the status %d for an answer", last.status)
					case last.status/100 == 4 && last.status != http.StatusTooManyRequests && i%2 == 1 && i/2 >= complete:
						// the vendor wants the parameter, or another one in its place
						if i/2 == 0 { // no other pair says more
							reason = "without " + p.Name + " the answer is an error, which shows that it has to be there and not that its value has an effect: " + d.wayOut(codec, op.ID, p.Name)
						}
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
	for _, file := range d.files {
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
	for i, file := range d.files {
		a := file.Operations[op]
		for _, other := range d.files[:i] {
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
// shows that the emulator looks at that one.
func (d *driver[C]) namesNothing(op, name string) bool {
	return slices.ContainsFunc(d.files, func(f caseFile) bool {
		written := f.Operations[op]
		return slices.ContainsFunc(written.NotFound, func(one map[string]any) bool {
			changed := differ(written.Params, merged(written.Params, one))
			return len(changed) == 1 && changed[0] == name
		})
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
func (d *driver[C]) wayOut(codec *openapi.Codec, op, name string) string {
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
	for i := start; i < min(end, len(o.records), len(o.calls)); i++ {
		if o.records[i].Op == op {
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
		codec := d.codecs[op.Spec]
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
		for _, name := range slices.Sorted(maps.Keys(listed)) {
			fail(name, "it is listed as unchecked, and the operation has no such parameter")
		}
	}
	return missing, unchecked, unused
}

// invalid wants a violation of the request, for the parameter and nothing else, and an error of the
// vendor. Which status that has is judged only where the vendor says it.
func (d *driver[C]) invalid(codec *openapi.Codec, op contract.ScopeOperation, p openapi.Param, o *outcome) string {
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
		if r.Response == nil || r.Response.Status/100 != 4 {
			return fmt.Sprintf("record %d: the emulator takes a value that the specification forbids", r.Seq)
		}
	}
	return ""
}

// others says what became of the calls in a case that are of no operation, or of another one than it is about.
func others(o *outcome, op string) string {
	var out []string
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
	return strings.HasPrefix(r.Case, r.Op+"/invalid/") && f.Kind == contract.ReqParamInvalid
}
