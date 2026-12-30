package conformance

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// An operation can say all by its status, such as 204 for yes and 404 for no. The cases then list the parameters that lead to
// each status, and a client that takes one of these for an answer is right, also when it is that of an error.

// statusesOf are the statuses that the answers of a case list, the lowest first.
func statusesOf(answers map[string]contract.ListOrOne) []string {
	return slices.Sorted(maps.Keys(answers))
}

// checkAnswers wants statuses that the operation can have, and that say all by themselves when they are no errors, each with
// parameters that can be sent and that no other status has, in any of the files. An operation that needs none can have a status
// to which nothing leads that a client could send.
func (d *driver[C]) checkAnswers() error {
	asked := map[string][]wanted{} // by operation, so far
	for _, file := range d.files {
		var wrong []contract.Problem
		for _, op := range d.folder.Scope.Operations {
			c, written := d.codecs[op.Spec], file.Operations[op.ID]
			if c != nil && written.Expect != nil {
				wrong = append(wrong, askedBefore(asked, op.ID, wanted{file.path(), "expect", written.Params}, "operations."+op.ID+".expect", !c.Needs(op.ID))...)
			}
			for _, code := range statusesOf(written.Answers) {
				status, _ := strconv.Atoi(code) // the parser takes nothing else
				message := ""
				switch {
				case c == nil:
					message = "is for an operation of a REST API: any other says by its body what it answers"
				case !c.Declares(op.ID, status):
					message = "neither the specification nor the plan has it for the operation, but " + strings.Join(c.Statuses(op.ID), ", ")
				case status == http.StatusUnauthorized:
					message = "says that the credential is wrong, and the client has to give an error for it"
				case status < http.StatusBadRequest && c.HasBody(op.ID, status):
					message = "the specification declares a body for it: params and expect say what it has, and answers has the other statuses"
				default:
					wrong = append(wrong, unasked(c, op.ID, written, code)...)
					for i, one := range written.Answers[code] {
						wrong = append(wrong, askedBefore(asked, op.ID, wanted{file.path(), code, merged(written.Params, one)}, placeOf(op.ID, written, code, i), !c.Needs(op.ID))...)
					}
					continue
				}
				wrong = append(wrong, contract.Problem{At: "operations." + op.ID + ".answers." + code, Message: message})
			}
		}
		if len(wrong) > 0 {
			return &contract.InvalidError{File: file.path(), Problems: wrong}
		}
	}
	return nil
}

// wanted is a request of the cases, with the status that it leads to, or with expect.
type wanted struct {
	file, by string
	params   map[string]any
}

// askedBefore says when a request is there already for another answer. An operation without parameters that it needs may have
// that, because no parameter can lead to the other one.
func askedBefore(asked map[string][]wanted, op string, one wanted, at string, mayBoth bool) (out []contract.Problem) {
	for _, other := range asked[op] {
		if one.by == other.by || len(differ(one.params, other.params)) > 0 || mayBoth {
			continue
		}
		by := other.by
		if other.file != one.file {
			by += " in " + other.file
		}
		out = append(out, contract.Problem{At: at, Message: "has the same parameters as " + by + ", and only one of the two can be right"})
	}
	asked[op] = append(asked[op], one)
	return out
}

func placeOf(op string, written contract.OperationCases, code string, i int) string {
	at := "operations." + op + ".answers." + code
	if len(written.Answers[code]) > 1 {
		at += "[" + strconv.Itoa(i) + "]"
	}
	return at
}

// unasked names the parameters that a status needs and does not have, before they are put over params.
func unasked(c *openapi.Codec, op string, written contract.OperationCases, code string) (out []contract.Problem) {
	for i, one := range written.Answers[code] {
		request := merged(written.Params, one)
		for _, p := range c.Params(op) {
			if _, there := request[p.Name]; p.Required && !there {
				out = append(out, contract.Problem{At: placeOf(op, written, code, i) + "." + p.Name, Message: "is missing"})
			}
		}
	}
	return out
}

// spreadAnswers puts the parameters of each status over params. Without an expect the first of them, which is that of a good
// answer when there is one, is the valid request of the operation, for the cases that need one.
func (d *driver[C]) spreadAnswers() {
	for _, file := range d.files {
		for id, written := range file.Operations {
			for _, code := range statusesOf(written.Answers) {
				for i, one := range written.Answers[code] {
					written.Answers[code][i] = merged(written.Params, one)
				}
			}
			if codes := statusesOf(written.Answers); len(codes) > 0 && written.Expect == nil {
				written.Params = written.Answers[codes[0]][0]
				file.Operations[id] = written
			}
		}
	}
}

// isAnswer tells whether the cases say that a status is an answer of an operation.
func (d *driver[C]) isAnswer(op string, status int) bool {
	return slices.ContainsFunc(d.files, func(f caseFile) bool { return f.Operations[op].Answers[strconv.Itoa(status)] != nil })
}

// lists tells whether the cases have a request for a status. Where they have it for more than one, leadsTo says which it is.
func (d *driver[C]) lists(op string, params map[string]any, status int) bool {
	return slices.ContainsFunc(d.files, func(f caseFile) bool {
		return slices.ContainsFunc(f.Operations[op].Answers[strconv.Itoa(status)], func(one map[string]any) bool { return len(differ(one, params)) == 0 })
	})
}

// expects tells whether a request is one that has an expect.
func (d *driver[C]) expects(op string, params map[string]any) bool {
	return slices.ContainsFunc(d.files, func(f caseFile) bool {
		written := f.Operations[op]
		return written.Expect != nil && len(differ(written.Params, params)) == 0
	})
}

// isOpen tells whether the cases have a request for another answer too, so that only the emulator says which one it gets.
func (d *driver[C]) isOpen(op string, params map[string]any, status int) bool {
	return d.expects(op, params) || slices.ContainsFunc(d.files, func(f caseFile) bool {
		return slices.ContainsFunc(statusesOf(f.Operations[op].Answers), func(code string) bool {
			other, _ := strconv.Atoi(code)
			return other != status && d.lists(op, params, other)
		})
	})
}

// got is a status that a request of answers, or one with an expect, had in the run.
type got struct {
	op     string
	params map[string]any
	kind   string // of the credential
	status int
}

// statusesGot are those that a listed request had in the run with a kind of credential. One is right, more are not.
func (d *driver[C]) statusesGot(op string, params map[string]any, kind string) (out []int) {
	for _, one := range d.got {
		if one.op == op && one.kind == kind && len(differ(one.params, params)) == 0 {
			out = append(out, one.status)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// leadsTo tells, after the run, whether a status is the one that a request has to get with a kind of credential: the cases have
// it for the request, and where they have others too, it is the one that came.
func (d *driver[C]) leadsTo(op string, params map[string]any, status int, kind string) bool {
	statuses := d.statusesGot(op, params, kind)
	return d.lists(op, params, status) && (len(statuses) == 0 || slices.Contains(statuses, status))
}

// isAsked tells whether the cases have a request that leads to a status and to no other one.
func (d *driver[C]) isAsked(op string, status int) bool {
	return slices.ContainsFunc(d.files, func(f caseFile) bool {
		return slices.ContainsFunc(f.Operations[op].Answers[strconv.Itoa(status)], func(one map[string]any) bool { return !d.isOpen(op, one, status) })
	})
}

// wayToList says what to do when a 404 is an answer and the cases do not list it.
func (d *driver[C]) wayToList(op contract.ScopeOperation, status int) string {
	c := d.codecs[op.Spec]
	if c == nil || status != http.StatusNotFound {
		return ""
	}
	if _, ok := c.SaysByStatus(op.ID); !ok {
		return ""
	}
	if c.Needs(op.ID) {
		return ". When that is right, answers lists the 404 too, with parameters that lead to it"
	}
	return ". When that is right, answers lists the 404 too: 404: {} where no parameter leads to it"
}

// answerCases ask for each status with each kind of credential.
func (d *driver[C]) answerCases(op contract.ScopeOperation, name func(string) string, written contract.OperationCases) []testCase {
	if len(written.Answers) == 0 { // as with any operation that is none of REST
		return nil
	}
	var out []testCase
	beside := []string{"what the client makes of the answer was not looked at: its status says all"}
	if _, ok := d.codecs[op.Spec].SaysByStatus(op.ID); !ok && written.Expect == nil {
		beside = append(beside, "the operation has a good answer with a body too, and the case has no expect for it")
	}
	for _, code := range statusesOf(written.Answers) {
		status, _ := strconv.Atoi(code)
		for _, kind := range d.kinds() {
			for i, params := range written.Answers[code] {
				id := name(strings.TrimSuffix("answers/"+code+"/"+kind, "/"))
				if i > 0 {
					id += "#" + strconv.Itoa(i+1)
				}
				out = append(out, testCase{id: id, op: op.ID, auth: kind,
					notes: append(d.notesOf(op, kind), beside...),
					run: func(ctx context.Context, c *caller) error {
						return c.askAgain(ctx, op.ID, params, kind)
					},
					judge: func(o *outcome) string { return d.answered(o, op.ID, params, status) }})
			}
		}
	}
	return out
}

// keep keeps the status that a request got by the calls after the first ones; 0 when there was none.
func (c *caller) keep(op string, params map[string]any, kind string, from int) int {
	calls := callsOf(op, c.sent()[from:])
	if len(calls) == 0 {
		return 0
	}
	status := calls[len(calls)-1].status
	c.got = append(c.got, got{op, params, kind, status})
	return status
}

// askAgain asks twice: an emulator with now one answer and now the other can fit the order of the cases. Where another
// kind of credential got another status before, either the credential decides or the count of the calls. So both kinds ask again,
// in an order that no period of up to 8 calls fits.
func (c *caller) askAgain(ctx context.Context, op string, params map[string]any, kind string) error {
	var first error
	ask := func(as string, call func() error) (status int) {
		from := len(c.sent())
		if err := call(); first == nil {
			first = err
		}
		return c.keep(op, params, as, from)
	}
	withLibrary := func() error { _, err := c.call(ctx, op, params); return err }
	without := func(as string) func() error {
		return func() error {
			if _, err := c.as(ctx, as, op, params); !isAnswer(err) {
				return err
			}
			return nil
		}
	}
	status := ask(kind, withLibrary)
	if ask(kind, withLibrary) == 0 { // it keeps what it got
		ask(kind, without(kind))
	}
	i := slices.IndexFunc(c.before, func(b got) bool {
		return b.op == op && b.kind != kind && b.status != status && len(differ(b.params, params)) == 0
	})
	if i >= 0 {
		other := c.before[i].kind
		for _, as := range []string{other, other, other, kind, other, kind} {
			ask(as, without(as))
		}
	}
	return first
}

// answered wants one status and no other, and a client that takes it for an answer. The proxy has looked at the body. Where the
// same request is listed for another answer, which only the state of the emulator and the credential decide, that one is right too.
func (d *driver[C]) answered(o *outcome, op string, params map[string]any, status int) string {
	if reason := allOK(o, op); reason != "" {
		return reason
	}
	var each []string // kind of credential, with what it got
	var all []int
	isSteady := true
	for _, kind := range d.kinds() {
		statuses := d.statusesGot(op, params, kind)
		for _, one := range statuses {
			each = append(each, strings.TrimSuffix(strconv.Itoa(one)+" with "+kind, " with "))
		}
		all, isSteady = append(all, statuses...), isSteady && len(statuses) < 2
	}
	if !isSteady {
		return "the same request got the statuses " + strings.Join(each, ", ") + ", and the emulator held the same each time: with one credential it has one answer"
	}
	_, calls := o.of(op)
	last := calls[len(calls)-1].status
	isExpected := last < http.StatusBadRequest && d.expects(op, params) // the case valid looks at the object
	if last != status && !isExpected && !d.lists(op, params, last) {
		return fmt.Sprintf("the answer has the status %d, and answers in the cases has %d for these parameters", last, status)
	}
	if !slices.Contains(all, status) {
		o.notes = append(o.notes, fmt.Sprintf("nothing was asked for the status %d: no parameter leads to it, and the answer has %d", status, last))
	}
	if slices.Sort(all); d.isOpen(op, params, status) && len(slices.Compact(all)) > 1 {
		o.notes = append(o.notes, "the answer depends on the credential: "+strings.Join(each, ", "))
	}
	if o.err != nil {
		return fmt.Sprintf("the client has an error for the status %d, which is an answer: %s", last, errorText(o.err))
	}
	return ""
}

// takes makes an answer of an error for a status that the cases list for the request, for a call without a client library. One that
// is played, such as the 403 of a limit, is none.
func (d *driver[C]) takes(op string, params map[string]any, isPlayed bool, err error) error {
	if status, is := errors.AsType[statusError](err); is && !isPlayed && d.lists(op, params, int(status)) {
		return nil
	}
	return err
}
