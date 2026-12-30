package codec

import "cmp"

// Param is a parameter of an operation, with values to try. Only what the specification itself shows is tried: a
// text, a cursor or an id that is made up names nothing, and a right emulator refuses it.
type Param struct {
	Name, In string
	Required bool
	Valid    []any    // every value of an enum, or the bounds, or the default; empty when its schema shows none
	Invalid  []any    // each breaks the schema; empty when it takes every text
	Or       []string // the other members of its oneof, of which a request has one; protobuf only
}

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
