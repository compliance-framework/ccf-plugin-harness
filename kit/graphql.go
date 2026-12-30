package kit

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/graphql"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/hostmap"
	"github.com/compliance-framework/ccf-plugin-harness/internal/query"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
	"github.com/compliance-framework/ccf-plugin-harness/kit/gql"
)

// Resolver gives the value of a GraphQL field: an object, a list, a leaf, or what gql.Connection makes of a list. parent
// is the object that the field is on, and nil for a field of the root. args has the defaults of the schema. A field that
// gives an interface or a union needs __typename in the object.
//
// An error of this package, or of package gql, stands among the errors of the answer, with a null at the field or at the
// nearest thing above it that can be null. Any other error is a fault of the emulator. A null that the schema does not
// allow is written as it is, and the proxy reports it.
type Resolver func(r *Request, parent Object, args map[string]any) (any, error)

// Field registers the resolver of a field, such as Query.organization or Organization.teams. A leaf without one is read
// from the object that it is on, and any other field without one is a gap. It panics on a field that the scope does not
// have, and on a second resolver.
func (s *Server) Field(coordinate string, r Resolver) {
	var types []string
	if !slices.ContainsFunc(s.world.routes, func(route hostmap.Route) bool {
		g, ok := route.Codec.(*graphql.Codec)
		if ok && types == nil {
			types = g.OfTypes(coordinate)
		}
		return ok && g.HasField(coordinate)
	}) {
		if types != nil {
			kind, _, _ := strings.Cut(coordinate, ".")
			panic("kit: " + coordinate + " is a field of the interface " + kind + ", and the kit asks for one resolver for each type that it stands for: " + strings.Join(types, ", "))
		}
		panic("kit: " + coordinate + " is no GraphQL field that the scope has")
	}
	if s.fields[coordinate] != nil {
		panic("kit: " + coordinate + " has a resolver already")
	}
	if s.handlers[coordinate] != nil {
		panic("kit: " + coordinate + " has a handler already")
	}
	s.fields[coordinate] = r
}

// fieldError is an error of one field, with what the vendor writes beside its message.
type fieldError struct {
	message string
	more    map[string]any
}

func (e *fieldError) Error() string { return e.message }

// FieldError is an error of a GraphQL field. more are the fields that the vendor's errors have beside message, such as
// type or extensions; it can be nil.
func FieldError(message string, more map[string]any) error {
	return &fieldError{message: message, more: more}
}

// ofClient tells an error that is an answer from a fault of the emulator.
func ofClient(err error) bool {
	_, field := errors.AsType[*fieldError](err)
	_, argument := errors.AsType[gql.ArgumentError](err)
	return field || argument || asStatus(err) != nil
}

// entryOf is an error as it stands in the errors of an answer.
func entryOf(err error) map[string]any {
	out := map[string]any{}
	if e, ok := errors.AsType[*fieldError](err); ok {
		maps.Copy(out, e.more)
	}
	out["message"] = err.Error()
	return out
}

const queryNode = "Query.node"

// nodes are the resources whose schema in harness.yaml is a GraphQL type with an id.
func (w *world) nodes() (out []contract.Resource) {
	for _, r := range w.folder.Config.Resources {
		if g, ok := w.store.schemas[r.Name].(*graphql.Codec); ok && g.HasField(r.Schema+".id") {
			out = append(out, r)
		}
	}
	return out
}

// node finds a stored object by its id. An emulator whose store has other objects registers a resolver of its own.
func (s *Server) node(r *Request, _ Object, args map[string]any) (any, error) {
	for _, resource := range s.world.nodes() {
		for _, o := range r.Store.List(resource.Name, "") {
			if o["id"] == args["id"] {
				o["__typename"] = resource.Schema
				return o, nil
			}
		}
	}
	return nil, FieldError("Could not resolve to a node with that id", nil)
}

// answers tells whether something answers a root field.
func (s *Server) answers(op string) bool {
	return s.handlers[op] != nil || s.fields[op] != nil || op == queryNode && len(s.world.nodes()) > 0
}

// graphql answers a document. What breaks the schema never reaches a resolver.
func (s *Server) graphql(c *call, g *graphql.Codec) (*Response, error) {
	switch c.match.Status {
	case codec.Unknown:
		why := g.WhyUnknown(c.raw)
		if c.raw.Method != http.MethodPost {
			return nil, NotFound()
		}
		return refused(why)
	case codec.Unscoped:
		return s.fieldGap(c, c.match.Fields), nil
	}
	call, variables, problems := g.Prepare(c.raw)
	if len(problems) > 0 {
		var why []string
		for _, p := range problems {
			why = append(why, p.At+" "+p.Rule)
		}
		return refused(why...)
	}
	var gaps []string
	for _, id := range c.operations() {
		op, _ := s.world.folder.Scope.Operation(id)
		if strings.HasPrefix(id, "Mutation.") && op.Use != contract.UseSeed { // the plan says that nothing changes the vendor's state by it
			gaps = append(gaps, id)
		}
	}
	if len(gaps) > 0 {
		return s.fieldGap(c, gaps), nil
	}
	return s.changing(c, func(r *Request) (*Response, error) {
		if h := s.handlers[c.Op]; h != nil {
			return s.run(h, r)
		}
		return s.execute(c, g, call, variables)
	})
}

// execute answers a document from the resolvers.
func (s *Server) execute(c *call, g *graphql.Codec, call *query.Call, variables map[string]any) (*Response, error) {
	var broken error
	split := false
	if c.splits() {
		for _, id := range c.operations() {
			op, _ := s.world.folder.Scope.Operation(id)
			if op.StopsEarly != "" { // nothing tells of which operation a connection is, so none of the document is split
				split = false
				break
			}
			split = split || op.Pagination == contract.PaginationConnection
		}
	}
	schema, index := g.Schema()
	answer, err := gql.Execute(schema, index, call, variables, func(f gql.Field) (value any, known bool, err error) {
		resolve := s.fields[f.Coordinate]
		switch {
		case broken != nil:
			return nil, true, broken
		case resolve == nil && f.Coordinate == queryNode && s.answers(queryNode):
			resolve = s.node
		case resolve == nil:
			return nil, false, nil
		}
		before := maps.Clone(c.Store.state)
		c.Store.touched = map[string]bool{} // so that a change is made on a copy, and before stays as it is
		value, err, broken = s.resolved(resolve, c.Request, f)
		if err != nil { // the others of the document go on, without what this one changed
			c.Store.state = before
		} else if split {
			value = splitConnection(value, f.Args)
		}
		return value, true, err
	})
	wrong, isBroken := errors.AsType[*gql.BrokenError](err)
	switch {
	case broken != nil:
		return nil, broken
	case isBroken:
		s.log("the emulator cannot answer " + c.Op + ": " + wrong.Error())
		return nil, errBroken("typename") + at(placeOf(s.fields[wrong.Coordinate]))
	case err != nil: // the query asks for too much
		return refused(err.Error())
	case len(answer.Gaps) > 0:
		return s.fieldGap(c, answer.Gaps), nil
	}
	resp, err := finished(JSON(http.StatusOK, answer.Body(entryOf)))
	if err != nil {
		s.log(fmt.Sprintf("the answer of %s has something in it that cannot be sent: %v", c.Op, err))
	}
	return resp, err
}

// splitConnection gives the start of a connection that has all the rest of its list on this page. The cursor of its last edge
// leads on, whatever made the cursors. It splits the rest again, until there is one item: nothing tells it that this is one.
func splitConnection(value any, args map[string]any) any {
	whole, _ := value.(map[string]any)
	info, _ := whole["pageInfo"].(map[string]any)
	edges, _ := whole["edges"].([]any)
	if info["hasNextPage"] != false || args["last"] != nil || args["before"] != nil || len(edges) < 2 {
		return value
	}
	size := third(len(edges))
	last, _ := edges[size-1].(map[string]any)
	if last["cursor"] == nil {
		return value
	}
	out, first := maps.Clone(whole), maps.Clone(info)
	first["hasNextPage"], first["endCursor"] = true, last["cursor"]
	out["pageInfo"], out["edges"] = first, edges[:size]
	if nodes, _ := whole["nodes"].([]any); len(nodes) == len(edges) {
		out["nodes"] = nodes[:size]
	}
	return out
}

// resolved calls a resolver. broken is a fault of the emulator itself.
func (s *Server) resolved(resolve Resolver, r *Request, f gql.Field) (value any, err, broken error) {
	defer func() {
		if p := recover(); p != nil {
			place := placeOfPanic(resolve)
			s.log(fmt.Sprintf("the resolver of %s panics at %s: %s\n%s", f.Coordinate, place, said.Value(p), debug.Stack()))
			value, err, broken = nil, nil, errBroken("panic")+at(place)
		}
	}()
	value, err = resolve(r, f.Parent, f.Args)
	if err != nil && !ofClient(err) {
		s.log(fmt.Sprintf("the resolver of %s, at %s, fails: %s", f.Coordinate, placeOf(resolve), said.Error(err)))
		return nil, nil, errBroken("error") + at(placeOf(resolve))
	}
	return value, err, nil
}

// refused is the answer to a document that nothing can be done with. GraphQL tells of errors with the status 200.
func refused(why ...string) (*Response, error) {
	list := make([]any, len(why))
	for i, message := range why {
		list[i] = map[string]any{"message": message}
	}
	return finished(JSON(http.StatusOK, map[string]any{"errors": list}))
}

// fieldGap says which fields nothing answers.
func (s *Server) fieldGap(c *call, fields []string) *Response {
	why := make([]string, 0, len(fields)+1)
	for _, f := range fields {
		why = append(why, f+" is not implemented")
	}
	if len(why) == 0 {
		why = append(why, c.Op+" is not implemented")
	}
	resp, err := refused(why...)
	if err != nil {
		return s.vendorError(c, err)
	}
	resp.Header.Set(contract.GapHeader, contract.Gap{Op: c.Op, Fields: fields}.Header())
	return resp
}
