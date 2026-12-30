package kit

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// List answers with the page of a list that a request asks for, inside an object. field is where the answer has the items:
// a name such as assets, or a JSON pointer such as /data/items. What leads to the next page goes where a protobuf
// specification has it, and for OpenAPI where next under pages in harness.yaml says, as the value for the parameter. Where
// the vendor has an address there, use Cut and JSON. Page is for an answer that is the list itself, and gql.Connection for
// GraphQL.
//
// An answer that counts the whole list needs WithTotal:
//
//	return kit.List(r, "assets", r.Store.List("asset", ""), kit.WithTotal("totalSize"))
func List[T any](r *Request, field string, items []T, options ...ListOption) (*Response, error) {
	if contract.IsGraphQL(r.operation.ID) {
		return nil, misuse("kit: List is not for GraphQL: use gql.Connection, which counts by itself")
	}
	slice, err := Cut(r, items)
	if err != nil {
		return nil, err
	}
	if slice.Items == nil {
		slice.Items = []T{}
	}
	body := Object{}
	setAt(body, field, slice.Items)
	switch name := r.paging.Name(); {
	case slice.Next == "":
	case r.paging.Next != "" && (name == r.paging.Page || name == r.paging.Offset):
		setAt(body, r.paging.Next, json.Number(slice.Next))
	case r.paging.Next != "":
		setAt(body, r.paging.Next, slice.Next)
	case name == r.paging.Cursor && slice.Link == "":
		return nil, misuse(r.operation.ID + ": nothing says where the answer has what leads to the next page: name it as next under pages in " + contract.ConfigFile + ", or use Cut and JSON")
	}
	for _, option := range options {
		option(body, slice.Total)
	}
	resp := JSON(http.StatusOK, body)
	if slice.Link != "" {
		resp.Header.Set("Link", slice.Link)
	}
	return resp, nil
}

// misuse is a mistake in the code of a handler. Its text has no value of a request, so it is said at every log level.
type misuse string

func (e misuse) Error() string { return string(e) }

// ListOption adds to the answer of List.
type ListOption func(body Object, total int)

// WithTotal writes how many items the whole list has, on every page. field is its place, as for the items: totalSize for
// the field total_size of a protobuf message, total_count or /meta/total as an OpenAPI specification has it. The kit does
// not write a total by itself, and the conformance suite finds one that is missing.
func WithTotal(field string) ListOption {
	return func(body Object, total int) { setAt(body, field, total) }
}

// setAt writes a value in a place of an object: a name, or a JSON pointer.
func setAt(body Object, at string, value any) {
	names := []string{at}
	if pointer, ok := strings.CutPrefix(at, "/"); ok {
		names = strings.Split(pointer, "/")
		for i, name := range names {
			names[i] = strings.NewReplacer("~1", "/", "~0", "~").Replace(name)
		}
	}
	last := len(names) - 1
	for _, name := range names[:last] {
		inside, ok := body[name].(Object)
		if !ok {
			inside = Object{}
			body[name] = inside
		}
		body = inside
	}
	body[names[last]] = value
}
