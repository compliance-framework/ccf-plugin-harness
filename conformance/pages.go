package conformance

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// paginated follows the pages of a list that has more objects than fit on one.
func (d *driver[C]) paginated(op contract.ScopeOperation, id string, written contract.OperationCases) testCase {
	c := testCase{id: id, op: op.ID}
	plan := written.Paginate
	if plan == nil {
		c.fails = "cases.yaml has no paginate, and the scope says that the operation has pages"
		return c
	}
	expect := *pageExpect(written)
	if d.graphs[op.Spec] != nil || d.protos[op.Spec] != nil {
		expect = *d.placed(op, http.StatusOK, &expect)
	}
	entry := d.repeated(plan.Resource, expect.Parent, expect.Where)
	if entry == nil {
		c.fails = d.noEntry(plan.Resource, &expect)
		return c
	}
	paging := d.pagingOf(op, &expect)
	if paging.Name() == "" && d.graphs[op.Spec] != nil {
		c.fails = "no one connection with first and after is known to have the resource " + plan.Resource + ": at in expect says where its items are, such as /teams/nodes"
		return c
	}
	if paging.Name() == "" {
		c.fails = "nothing tells which parameter leads to a page; harness.yaml says it under pages"
		return c
	}
	more := *entry
	more.Repeat = plan.Repeat
	c.seed = &contract.Scenario{APIVersion: d.baseline.APIVersion, Kind: d.baseline.Kind, Extends: kit.Baseline,
		Metadata: contract.ScenarioMetadata{Name: "paginated", Description: "More objects than fit on one page"},
		State:    map[string][]contract.StateEntry{plan.Resource: {more}}}
	var links []*link
	c.run = func(ctx context.Context, c *caller) error {
		most := mostPages(d.heldFor(&expect, c.held), plan.PageSize)
		for range 2 { // the order has to be the same
			if err := d.follow(ctx, c, op, paging, written.Params, plan.PageSize, most); err != nil {
				return err
			}
		}
		// The next page as a client gets it that follows the address, and builds none.
		var err error
		links, err = d.followLinks(ctx, c, op, &expect)
		return err
	}
	c.judge = func(all *outcome) string {
		o := all.withoutLinks()
		if reason := allOK(o, op.ID); reason != "" {
			return reason
		}
		_, calls := o.of(op.ID)
		if pages, is := errors.AsType[stopped](o.err); is {
			return pages.Error() + d.tooLong(calls[max(0, len(calls)-int(pages)):], &expect, o.state, plan.PageSize)
		}
		if o.err != nil {
			return "the client has an error: " + errorText(o.err)
		}
		if last := calls[len(calls)-1]; last.failed() {
			return "the client takes " + last.what() + " for an answer"
		}
		half := len(calls) / 2
		if len(calls)%2 != 0 || len(o.outputs) != len(calls) {
			return fmt.Sprintf("the same list has %d pages in two walks", len(calls))
		}
		for i := range half {
			if string(calls[i].body) != string(calls[half+i].body) {
				return "the order of the list changes"
			}
		}
		for _, l := range links {
			if half < 2 {
				break // the client does not know how to go on, which is told below
			}
			reason, note := l.leads(calls[1], &expect)
			if reason != "" {
				return reason
			}
			if note != "" {
				all.notes = append(all.notes, note)
			}
		}
		if reason := allOK(all, op.ID); reason != "" {
			return reason
		}
		if paging.LastID != "" {
			if reason := startsBehind(paging, calls[:half], &expect); reason != "" {
				return reason
			}
		}
		_, held, err := d.expected(&expect, o.state)
		if err != nil {
			return err.Error()
		}
		pages := half
		if last, _, err := itemsIn(calls[half-1].body, &expect); half > 1 && paging.Page+paging.Offset != "" && err == nil && len(last) == 0 {
			if next, _ := saidNext(op.Pagination, paging, calls[half-2].header, calls[half-2].body); next == "" {
				pages-- // a client that counts finds the end there, and no answer led it to it
			}
		}
		if reason := countPages(len(held), plan.PageSize, pages); reason != "" {
			seen := 0
			for _, page := range calls[:half] {
				items, _, err := itemsIn(page.body, &expect)
				if err != nil {
					return err.Error()
				}
				seen += len(items)
			}
			if half > 1 { // the client knows how to go on
				if seen != len(held) {
					reason = fmt.Sprintf("the %d pages that the client followed have %d objects together, and the emulator holds %d", half, seen, len(held))
				}
			} else if op.Pagination == contract.PaginationLink {
				reason += ". The scope says that the next page is in the Link header"
			} else if o.raw && paging.Next == "" {
				reason += ". conformance.HTTP finds the next page in the Link header, in a field such as next_cursor, or by counting: say with next under pages in harness.yaml where the answer has it"
			}
			return reason
		}
		reason := d.compare(op, &expect, o, calls[:half], o.outputs)
		if reason == "" {
			counts, totals := pageCounts{}, []string(nil)
			for i, page := range calls[:half] {
				if items, beside, err := itemsIn(page.body, &expect); err == nil {
					counts.add(beside, len(items), i == 0)
					totals = totalsIn(beside, len(held))
				}
			}
			reason = o.ofPageOnly(counts, len(held), plan.OfPage, totals)
		}
		all.wary, all.notes = append(all.wary, o.wary...), append(all.notes, o.notes...)
		return reason
	}
	return c
}

// pageExpect is what the pages of a case have to hold together.
func pageExpect(written contract.OperationCases) *contract.CaseExpect {
	out := &contract.CaseExpect{Resource: written.Paginate.Resource}
	if e := written.Expect; e != nil {
		out.Parent, out.Where, out.At, out.As = e.Parent, e.Where, e.At, e.As
	}
	return out
}

// startsBehind wants every page after the first to be asked for with the id of the last item before it. A link
// that has something else, such as an offset, leads a client that builds its own request to another place.
func startsBehind(paging openapi.Paging, pages []exchange, expect *contract.CaseExpect) string {
	last := ""
	for i, page := range pages {
		if got := page.query.Get(paging.LastID); i > 0 && got != last {
			return fmt.Sprintf("page %d is asked for with %s=%s, and the %s of the last item before it is %s", i+1, paging.LastID, said.Value(got), paging.ID, said.Value(last))
		}
		items, _, err := itemsIn(page.body, expect)
		if err != nil {
			return err.Error()
		}
		if len(items) > 0 {
			item, _ := items[len(items)-1].(map[string]any)
			last = fmt.Sprint(item[paging.ID])
		}
	}
	return ""
}

// follow walks through the pages as the binding reports them, and stops where no list goes on that is nearly right.
func (d *driver[C]) follow(ctx context.Context, c *caller, op contract.ScopeOperation, paging openapi.Paging, params map[string]any, size, most int) error {
	if paging.Size != "" { // or else the vendor's pages have one size
		params = merged(params, map[string]any{paging.Size: size})
	}
	for range most {
		before := len(c.sent())
		out, err := c.call(ctx, op.ID, params)
		if out.next != nil {
			out.Next = out.next[paging.Name()]
		} else if calls := callsOf(op.ID, c.sent()[before:]); len(calls) > 0 {
			out.Next = ofConnection(out.Next, paging.Name(), calls[len(calls)-1].next)
		}
		if err != nil || out.Next == "" {
			return err
		}
		params = merged(params, map[string]any{paging.Name(): out.Next})
	}
	return stopped(most)
}

// ofConnection gives the cursor of the connection that a case goes through. A document of GraphQL can have several that go
// on, and a binding has one cursor to give: one of another connection says nothing of this one.
func ofConnection(given, name string, next map[string]string) string {
	for other, cursor := range next {
		if other != name && given != "" && cursor == given {
			return next[name]
		}
	}
	return given
}

// mostPages is how many pages the driver follows. An emulator that gives one object too few on each page comes to its end
// too, and then the reason counts them.
func mostPages(held, size int) int {
	return 2*pagesFor(held, max(size, 1)) + 10
}

func pagesFor(held, size int) int { return (held + size - 1) / size }

// progress is a walk through a list whose pages can have any size, as those of gRPC.
type progress struct {
	held, seen, idle int
}

// goesOn counts a page, and tells whether the walk can go on. A page counts against it when it has nothing, or when the pages
// before it had as many objects as the emulator holds: a right list, however short its pages are, has a few of these at most.
// So nobody follows more than ten pages for each object, and one page again and again ends soon. Objects are not told apart by
// what they have, because an answer can have only a field in which all are the same.
func (p *progress) goesOn(objects int) bool {
	const mostIdle = 10
	if p.idle++; objects > 0 && p.seen < p.held {
		p.idle = 0
	}
	p.seen += objects
	return p.idle < mostIdle
}

// stopped is the error of a walk that the driver ended, with the number of its pages.
type stopped int

func (s stopped) Error() string {
	return fmt.Sprintf("the driver stopped after %d pages, and the last one still leads on", int(s))
}

// tooLong compares the pages of a walk that was stopped with what the emulator holds.
func (d *driver[C]) tooLong(pages []exchange, expect *contract.CaseExpect, held state, size int) string {
	seen, there := 0, d.heldFor(expect, held)
	for _, page := range pages {
		items, _, err := itemsIn(page.body, expect)
		if err != nil {
			return ""
		}
		seen += len(items)
	}
	enough := ""
	if size > 0 {
		enough = fmt.Sprintf(", for which %d pages are enough", pagesFor(there, size))
	}
	return fmt.Sprintf(": they have %d objects together, and the emulator holds %d%s", seen, there, enough)
}

// whole is what a case valid has read.
type whole struct {
	pages       []exchange // one for each call of the binding
	wrong, note string
}

// readWhole makes the call of a case valid. When the answer has a part of the list and leads on, it reads the other pages
// too, with the credential of the case: an emulator can be wrong for one kind only.
func (d *driver[C]) readWhole(ctx context.Context, c *caller, op contract.ScopeOperation, written contract.OperationCases) (whole, error) {
	var out whole
	params, walk := written.Params, progress{}
	for {
		before := len(c.sent())
		given, err := c.call(ctx, op.ID, params)
		calls := callsOf(op.ID, c.sent()[before:])
		if err != nil || len(calls) == 0 {
			return out, err
		}
		page := calls[len(calls)-1]
		page.given = given.Next
		out.pages = append(out.pages, page)
		if e := written.Expect; e == nil || e.Key != "" || e.Empty || page.failed() {
			return out, nil
		}
		expect, n := d.placed(op, page.status, written.Expect), len(out.pages)
		paging, size := d.pagingOf(op, expect), d.sizeOf(op, expect, page)
		_, held, wrong := d.expected(expect, c.held)
		items, err := d.objects(op, expect, page)
		if paging.Name() == "" || wrong != nil || err != nil || n == 1 && len(items) >= len(held) {
			return out, nil // what is wrong is told when it is compared
		}
		if asked, was := params[paging.Name()]; n > 1 && was && d.sent(op, page, paging.Name()) != asked {
			out.wrong = "the answer leads to a next page, and the binding does not send " + paging.Name() + ", so the client reads the first page only"
			return out, nil
		}
		if !d.leadsOn(op, expect, page) {
			return out, nil
		}
		fit := min(size, len(held)-walk.seen)
		switch isShort := len(items) < fit; {
		case isShort && d.protos[op.Spec] == nil:
			out.wrong = fmt.Sprintf("page %d has %d objects and leads on, and it has to have %d: %d fit on a page, and the emulator holds %d for the list. When the vendor gives fewer than %d, the case has to ask for a size that it gives, with %s in params", n, len(items), fit, size, len(held), size, paging.Size)
			if d.codecs[op.Spec] != nil {
				out.wrong += ", or the specification has to have its maximum"
			}
			return out, nil
		case out.note != "":
		case isShort: // AIP-158 lets a server give fewer
			out.note = fmt.Sprintf("page %d has %d objects and leads on, and %d would fit: a server of gRPC may give fewer than were asked for, and the pages after it have the others", n, len(items), fit)
		case size == 0:
			out.note = fmt.Sprintf("page %d has %d of the %d objects, and neither the request nor the specification says how many fit on a page", n, len(items), len(held))
		}
		if walk.held = len(held); !walk.goesOn(len(items)) {
			out.wrong = stopped(n).Error() + d.tooLong(out.pages, expect, c.held, size)
			return out, nil
		}
		next := cmp.Or(d.nextIn(op, expect, page), page.given)
		if next == "" {
			if walk.seen < len(held) {
				out.wrong = "the answer leads to a next page, and neither the answer nor the binding says how to ask for it: next under pages in harness.yaml says where the answer has it"
			}
			return out, nil
		}
		params = merged(params, map[string]any{paging.Name(): next})
	}
}

// sent is what a request has for a parameter, as text.
func (d *driver[C]) sent(op contract.ScopeOperation, page exchange, name string) string {
	s, inBody := d.spec(op).(sender)
	if !inBody {
		return page.query.Get(name)
	}
	if page.request == nil {
		return ""
	}
	value, _ := s.Sent(op.ID, page.request, name)
	return Input{params: map[string]any{name: value}, asked: &asked{}}.Query(name)
}

// sizeOf is how many objects a page can have, as the request says it or the specification; 0 when neither does.
func (d *driver[C]) sizeOf(op contract.ScopeOperation, expect *contract.CaseExpect, page exchange) int {
	paging := d.pagingOf(op, expect)
	size, _ := strconv.Atoi(d.sent(op, page, paging.Size))
	if size < 1 {
		size = paging.Default
	}
	if paging.Max > 0 {
		size = min(size, paging.Max)
	}
	return max(size, 0)
}

// heldFor counts the objects that the emulator holds for a list. When expect is wrong, the case says so in the end.
func (d *driver[C]) heldFor(expect *contract.CaseExpect, held state) int {
	_, list, err := d.expected(expect, held)
	if err != nil {
		return len(held[expect.Resource])
	}
	return len(list)
}

// countPages wants every page of a list, and more than one: with one page nothing would be shown.
func countPages(held, size, followed int) string {
	switch want := pagesFor(held, size); {
	case want < 2:
		return fmt.Sprintf("the emulator holds %d objects for the list, which is one page only: paginate has to seed more of them", held)
	case followed != want:
		return fmt.Sprintf("the client follows %d pages, and there are %d", followed, want)
	}
	return ""
}

// noEntry says that the baseline has no entry to make more objects from, and all that such an entry needs.
func (d *driver[C]) noEntry(resource string, expect *contract.CaseExpect) string {
	needs := []string{"repeat: 1 or more", "{{n}} in its key"}
	if r := d.resource(resource); r != nil {
		needs[1] += " (" + strings.Join(r.Key, ", ") + ")"
	}
	why := ""
	if len(expect.Where) > 0 {
		needs = append(needs, "the values of where")
		if d.repeated(resource, expect.Parent, nil) != nil {
			why = ". No entry with repeat has these values"
		}
	}
	if expect.Parent != "" {
		needs = slices.Insert(needs, 2, "the parent that expect has")
		if d.repeated(resource, "", expect.Where) != nil {
			why = ". The entry with repeat has another parent"
		}
	}
	last := len(needs) - 1
	return "the baseline has no entry with repeat for the resource " + resource + " that expect would hold, to make more objects from. It needs one with " +
		strings.Join(needs[:last], ", ") + " and " + needs[last] + why
}

// repeated finds the entry of the baseline that makes several objects of a resource, of those that a list
// would show.
func (d *driver[C]) repeated(resource, parent string, where map[string]any) *contract.StateEntry {
	for _, e := range d.baseline.State[resource] {
		if e.Object == nil || e.Repeat == 0 || parent != "" && e.Parent != parent {
			continue
		}
		if fits(e.Object, where) {
			return &e
		}
	}
	return nil
}
