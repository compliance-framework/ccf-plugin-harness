package openapi

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Paging says how a client asks for a page of an operation. Of the four parameters that lead to a page most
// operations have one; the others are empty.
type Paging struct {
	Page   string // holds the number of the page
	Cursor string // holds a text that the page before gave
	LastID string // holds the id of the last item before the page
	Offset string // holds how many items come before it

	FromZero bool   // the first page has the number 0 and not 1
	Next     string // where an answer has what leads to the next page; empty: nobody says

	ID           string // the field of an item that LastID holds
	Size         string // holds how many items a page has
	Default, Max int    // of the size; 0 when the specification gives none
}

// First is the number of the first page.
func (p Paging) First() int {
	if p.FromZero {
		return 0
	}
	return 1
}

// Name is the parameter that leads to the next page: the first of those that the operation has.
func (p Paging) Name() string { return cmp.Or(p.Page, p.Cursor, p.LastID, p.Offset) }

// Paging reads an operation's parameters, by harness.yaml or by the names that are usual.
func (c *Codec) Paging(id string) Paging {
	paging, _ := c.paging(id)
	return paging
}

// CheckPages tells why it is not known how a client asks for the pages of an operation. A guess that is wrong
// gives a list without its end, and nothing in the exchange shows it.
func (c *Codec) CheckPages(id string) error {
	_, err := c.paging(id)
	return err
}

// The kinds of parameters that lead to a page, as harness.yaml calls them, with what each holds.
var pageKinds = []struct {
	key, holds string
	usual      []string // the names that tell the kind
	number     bool     // a parameter with a usual name has to be a number, or else it has to be none
	fits       []string // the kinds of pagination
}{
	{"page", "the number of the page", pageNames, true, []string{contract.PaginationPage, contract.PaginationLink}},
	{"cursor", "a text that the page before gave", cursorNames, false, []string{contract.PaginationCursor, contract.PaginationLink}},
	{"lastId", "the id of the last item before the page", nil, false, []string{contract.PaginationCursor, contract.PaginationLink}},
	{"offset", "how many items come before the page", offsetNames, true, []string{contract.PaginationPage, contract.PaginationCursor, contract.PaginationLink}},
}

func (c *Codec) paging(id string) (Paging, error) {
	var out Paging
	op := c.operations[id]
	if op == nil || op.Pagination == contract.PaginationNone {
		return out, nil
	}
	names := c.config.Pages[id]
	out.Next = names.Next
	sizes := sizeNames
	if names.Size != "" {
		sizes = []string{names.Size}
	}
	for _, name := range sizes {
		schema, there := op.query(name)
		if !there {
			continue
		}
		out.Size = name
		if schema != nil {
			if n, ok := schema.Default.(float64); ok {
				out.Default = int(n)
			}
			if schema.Max != nil {
				out.Max = int(*schema.Max)
			}
		}
		break
	}
	own := map[string]string{"page": names.Page, "cursor": names.Cursor, "lastId": names.LastID, "offset": names.Offset}
	named := names.Page+names.Cursor+names.LastID+names.Offset != ""
	fail := func(format string, args ...any) (Paging, error) {
		return out, fmt.Errorf("%s: %s, under pages in %s", id, fmt.Sprintf(format, args...), contract.ConfigFile)
	}
	if names.Size != "" && out.Size == "" {
		return fail("the specification does not have the parameter %s, and undeclaredParams does not either", names.Size)
	}
	var choices []string
	for _, kind := range pageKinds {
		to := map[string]*string{"page": &out.Page, "cursor": &out.Cursor, "lastId": &out.LastID, "offset": &out.Offset}[kind.key]
		name := own[kind.key]
		if !slices.Contains(kind.fits, op.Pagination) {
			if name != "" {
				return fail("its pagination is %s in the scope, which has no %s", op.Pagination, kind.key)
			}
			continue
		}
		choices = append(choices, kind.key+" ("+kind.holds+")")
		if name != "" {
			schema, there := op.query(name)
			if !there {
				return fail("the specification does not have the parameter %s, and undeclaredParams does not either", name)
			}
			if kind.key == "cursor" && isNumber(schema) {
				return fail("%s is a number, so it is no cursor: it is an offset or a lastId", name)
			}
			*to = name
		}
		for _, name := range kind.usual {
			if schema, there := op.query(name); there && !named && *to == "" && (schema == nil || schema.Type == nil || isNumber(schema) == kind.number) {
				*to = name
			}
		}
	}
	if out.Name() == "" {
		var query []string
		for _, p := range op.params {
			if p.In == openapi3.ParameterInQuery {
				query = append(query, p.Name)
			}
		}
		return fail("its pagination is %s, and nothing tells which parameter leads to a page and what it holds (its query has %s). Name it as %s",
			op.Pagination, cmp.Or(strings.Join(query, ", "), "none"), strings.Join(choices, ", "))
	}
	if schema, _ := op.query(out.Page); names.First != nil {
		out.FromZero = *names.First == 0
	} else {
		out.FromZero = schema != nil && startsAtZero(schema)
	}
	if out.LastID != "" {
		out.ID = cmp.Or(names.IDField, "id")
	}
	return out, nil
}

// startsAtZero tells whether the pages count from 0: their default is that, or there is none and it is the smallest.
func startsAtZero(s *openapi3.Schema) bool {
	if s.Default != nil {
		return s.Default == 0.0
	}
	return s.Min != nil && *s.Min == 0 && !s.ExclusiveMin.IsTrue()
}

// query looks for a parameter of the query, in the specification or among those that the vendor documents
// outside it, which have no schema.
func (op *operation) query(name string) (schema *openapi3.Schema, there bool) {
	for _, p := range op.params {
		if p.In == openapi3.ParameterInQuery && p.Name == name {
			if p.Schema == nil {
				return nil, true
			}
			return p.Schema.Value, true
		}
	}
	return nil, op.undeclared[name]
}

func isNumber(s *openapi3.Schema) bool {
	return s != nil && (s.Type.Includes(openapi3.TypeInteger) || s.Type.Includes(openapi3.TypeNumber))
}
