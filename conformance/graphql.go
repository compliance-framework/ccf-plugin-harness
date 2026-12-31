package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/graphql"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// The cases of a GraphQL operation are those of any other. What differs is here: a parameter is an argument, an answer
// tells of errors with the status 200, and it has the fields that the client asked for, by the client's own names.

// specification is what the driver asks of every codec.
type specification interface {
	Needs(op string) bool
	Params(op string) []codec.Param
	Misfit(op string, params map[string]any) []string
	Untried(op string) []string
	Errors(op string) []int
	Declares(op string, status int) bool
	Names(op string, status int) map[string]bool
	Build(op string, params map[string]any) (*codec.Request, error)
}

// spec is the codec of an operation; nil when there is none.
func (d *driver[C]) spec(op contract.ScopeOperation) specification {
	if g := d.graphs[op.Spec]; g != nil {
		return g
	}
	if c := d.aws[op.Spec]; c != nil {
		return c
	}
	if c := d.codecs[op.Spec]; c != nil {
		return c
	}
	if c := d.protos[op.Spec]; c != nil {
		return c
	}
	return nil
}

// Query is a binding that sends a GraphQL document as it stands, for a client that has no library, or whose types are
// not at hand. Each variable of the document gets the value of the parameter whose argument it is:
//
//	conformance.Query[C](`query($login: String!, $page: String) {
//		organization(login: $login) { teams(first: 50, after: $page) { nodes { name } pageInfo { hasNextPage endCursor } } }
//	}`)
//
// has the parameters login and Organization.teams.after. There is no type to compare then.
func Query[C any](document string) Call[C] {
	return func(ctx context.Context, _ C, in Input) (Output, error) {
		if in.document == nil {
			return Output{}, ownError("conformance.Query is for an operation of GraphQL, and conformance.HTTP for any other")
		}
		return in.document(ctx, document, func(name string) (any, bool) { return in.Value(name), in.Has(name) })
	}
}

// answerErrors is the error of a GraphQL call without a client library.
type answerErrors int

func (e answerErrors) Error() string { return exchange{errors: int(e)}.what() }

// failed tells whether an exchange has no answer for the client.
func (e exchange) failed() bool { return e.status >= http.StatusBadRequest || e.errors > 0 }

// what says how it failed.
func (e exchange) what() string {
	switch {
	case e.errors == 1:
		return "an error with the status 200"
	case e.errors > 1:
		return fmt.Sprintf("%d errors with the status 200", e.errors)
	}
	return fmt.Sprintf("the status %d", e.status)
}

// refused tells whether the vendor does not take the request.
func (e exchange) refused() bool {
	return e.errors > 0 || e.status/100 == 4 && e.status != http.StatusTooManyRequests
}

// graphQL gives an exchange the form that the cases read: the body is the value of the operation's field, under the names
// that the schema has.
func (e *exchange) graphQL(g *graphql.Codec, op string, asked *codec.Request) {
	e.request, e.asks = asked, asked.Body
	if e.status != http.StatusOK {
		return
	}
	view, err := g.Look(op, asked, e.body)
	if err != nil {
		return // the proxy tells of it
	}
	data, err := json.Marshal(view.Value)
	if err != nil {
		return
	}
	e.data, e.errors, e.next, e.apart, e.body = view.Data, view.Errors, view.Next, view.Apart, data
}

// ask makes a call of a GraphQL operation without a client library.
func (d *driver[C]) ask(ctx context.Context, t *transport, auth Auth, op contract.ScopeOperation, asked *codec.Request) (Output, error) {
	resp, err := d.deliver(ctx, t, auth, op, asked)
	if err != nil {
		return Output{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return Output{}, err
	}
	e := exchange{status: resp.StatusCode, body: body}
	if e.graphQL(d.graphs[op.Spec], op.ID, asked); e.errors > 0 {
		return Output{}, answerErrors(e.errors)
	}
	return Output{next: e.next}, nil
}

// graphPlace says where an answer has what an expect names, when only one place fits. A type of the schema tells it, and
// with a resource that has another specification's schema the only list.
func (d *driver[C]) graphPlace(g *graphql.Codec, op string, expect *contract.CaseExpect) string {
	r := d.resource(expect.Resource)
	if expect.At != "" || r == nil {
		return expect.At
	}
	kind := ""
	if g.HasSchema(r.Schema) {
		kind = r.Schema
	}
	if places := g.Places(op, kind, expect.Key == ""); len(places) == 1 {
		return places[0]
	}
	return "" // the answer itself
}

// nothingThere is a case that asks for what is not there. A vendor answers with an error, or with a null.
func (d *driver[C]) nothingThere(op contract.ScopeOperation, id string, params map[string]any) testCase {
	return testCase{id: id, op: op.ID,
		run: func(ctx context.Context, c *caller) error { _, err := c.call(ctx, op.ID, params); return err },
		judge: func(o *outcome) string {
			if reason := allOK(o, op.ID); reason != "" {
				return reason
			}
			_, calls := o.of(op.ID)
			last := calls[len(calls)-1]
			value, err := decoded(last.body)
			switch {
			case last.failed() && o.err == nil:
				return "the client takes " + last.what() + " for an answer"
			case last.failed():
				return ""
			case err != nil || value != nil:
				return "the answer has no error, and something in it that is not there"
			case o.err == nil:
				o.notes = append(o.notes, "the answer is null, and the client has no error: the plugin has to look for the null itself")
			}
			return ""
		}}
}

// errorsPlayed is a case with the answer that a vendor of GraphQL gives when it fails itself.
func (d *driver[C]) errorsPlayed(op contract.ScopeOperation, params map[string]any) testCase {
	return testCase{id: op.ID + "/error/errors", op: op.ID, faults: []contract.Fault{{Kind: contract.FaultQueryError, Op: op.ID}},
		run:   func(ctx context.Context, c *caller) error { _, err := c.call(ctx, op.ID, params); return err },
		judge: func(o *outcome) string { return recovered(o, op.ID, nil) }}
}

// invalidAnswer wants the errors that a vendor answers a request with that breaks its schema.
func invalidAnswer(r *contract.Record) string {
	if r.Response == nil || r.Response.Status/100 != 4 && r.Response.Errors == 0 {
		return "record " + strconv.Itoa(r.Seq) + ": the emulator takes a value that the schema forbids"
	}
	return ""
}

// isAnswer tells whether an error of a raw call says what the vendor answered, and not that there was no call.
func isAnswer(err error) bool {
	_, status := errors.AsType[statusError](err)
	_, errs := errors.AsType[answerErrors](err)
	return status || errs
}

// withoutRoot tells a value that lacks the root field from one that is wrong. A library of GraphQL has it in its types, and
// many a client gives only what is in it.
func (d *driver[C]) withoutRoot(op contract.ScopeOperation, value, answer any) string {
	fields, _ := answer.(map[string]any)
	if d.graphs[op.Spec] == nil || len(fields) != 1 {
		return ""
	}
	for name, inner := range fields {
		if got, err := typedAnswer(value, inner); err == nil && inner != nil && new(reading).same("", got, inner, nil) == "" {
			return ". The value fits what the answer has under " + name + ": conformance.Out takes it with the root field around it, such as struct{ " + strings.ToUpper(name[:1]) + name[1:] + " any }{value}"
		}
	}
	return ""
}
