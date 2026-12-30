package protobuf

import (
	"cmp"
	"fmt"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// The names that AIP-158 has for the fields of a list.
const (
	pageSize      = "page_size"
	pageToken     = "page_token"
	nextPageToken = "next_page_token"
)

// Paging says how a client asks for a page of an operation: the fields of the request by their names in JSON, and Next as
// the pointer of the field in the answer.
func (c *Codec) Paging(id string) codec.Paging {
	if op := c.operations[id]; op != nil {
		return op.paging
	}
	return codec.Paging{}
}

// CheckPages finds nothing: New has refused an operation whose pages are not known.
func (c *Codec) CheckPages(string) error { return nil }

func pagingOf(op *operation, names contract.PageParams) (codec.Paging, error) {
	if op.Pagination == contract.PaginationNone {
		return codec.Paging{}, nil
	}
	fail := func(format string, args ...any) (codec.Paging, error) {
		return codec.Paging{}, fmt.Errorf("%s: %s: say it under pages in %s", op.ID, fmt.Sprintf(format, args...), contract.ConfigFile)
	}
	if names.Page+names.Offset+names.LastID != "" {
		return fail("its pagination is %s, which has a cursor and a size", op.Pagination)
	}
	request, answer := op.method.Input(), op.method.Output()
	cursor, size := fieldOf(request, cmp.Or(names.Cursor, pageToken)), fieldOf(request, cmp.Or(names.Size, pageSize))
	next := fieldOf(answer, strings.TrimPrefix(cmp.Or(names.Next, nextPageToken), "/"))
	switch {
	case cursor == nil || cursor.Kind() != protoreflect.StringKind || cursor.IsList():
		return fail("%s has no text %s, which leads to a page", request.FullName(), cmp.Or(names.Cursor, pageToken))
	case size == nil || size.Kind() != protoreflect.Int32Kind && size.Kind() != protoreflect.Uint32Kind || size.IsList():
		return fail("%s has no number %s, which holds how many items a page has", request.FullName(), cmp.Or(names.Size, pageSize))
	case next == nil || next.Kind() != protoreflect.StringKind || next.IsList():
		return fail("%s has no text %s, which leads to the next page", answer.FullName(), cmp.Or(names.Next, nextPageToken))
	}
	return codec.Paging{Cursor: cursor.JSONName(), Size: size.JSONName(), Next: "/" + next.JSONName()}, nil
}

// nextPage tells whether a request asks for a page after the first. A body that cannot be read is the matter of the check.
func (c *Codec) nextPage(id string, req *codec.Request) bool {
	op := c.operations[id]
	if op == nil || op.Pagination == contract.PaginationNone {
		return false
	}
	m := c.request(op, req)
	return m != nil && m.Get(fieldOf(op.method.Input(), op.paging.Cursor)).String() != ""
}

// More implements codec.Pager.
func (c *Codec) More(id string, _ *codec.Request, resp *codec.Response) (more, told bool) {
	op := c.operations[id]
	if op == nil || op.Pagination == contract.PaginationNone {
		return false, true
	}
	messages, ok := c.good(op, resp) // an error over REST is no message at all
	return ok && len(messages) == 1 && messages[0].Get(fieldOf(op.method.Output(), strings.TrimPrefix(op.paging.Next, "/"))).String() != "", true
}

// checkPage checks what one page can show. The items are in the first repeated field, as AIP-4233 has it.
func (c *Codec) checkPage(f *findings, op *operation, request, answer protoreflect.Message) {
	if op.Pagination == contract.PaginationNone {
		return
	}
	in, out := request.Descriptor(), answer.Descriptor()
	items := listIn(out)
	size := request.Get(fieldOf(in, op.paging.Size))
	most := uint64(0) // none was asked for
	if v, ok := size.Interface().(int32); ok && v > 0 {
		most = uint64(v)
	} else if v, ok := size.Interface().(uint32); ok {
		most = uint64(v)
	}
	if items != nil && most > 0 && uint64(answer.Get(items).List().Len()) > most {
		f.add(contract.ResPagination, "/"+items.JSONName(), "has more items than the page size")
	}
	next := answer.Get(fieldOf(out, strings.TrimPrefix(op.paging.Next, "/"))).String()
	if next != "" && next == request.Get(fieldOf(in, op.paging.Cursor)).String() {
		f.add(contract.ResPagination, op.paging.Next, "leads to the same page")
	}
}

// listIn finds the field with the items of a list; nil when an answer is none.
func listIn(answer protoreflect.MessageDescriptor) (items protoreflect.FieldDescriptor) {
	for i := range answer.Fields().Len() {
		if one := answer.Fields().Get(i); one.IsList() && (items == nil || one.Number() < items.Number()) {
			items = one
		}
	}
	return items
}

// fieldOf finds a field by either of its names.
func fieldOf(m protoreflect.MessageDescriptor, name string) protoreflect.FieldDescriptor {
	return cmp.Or(m.Fields().ByName(protoreflect.Name(name)), m.Fields().ByJSONName(name))
}
