package conformance

import (
	"context"
	"errors"
	"fmt"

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
	parent, place := "", ""
	if written.Expect != nil {
		parent, place = written.Expect.Parent, written.Expect.At
	}
	var where map[string]any
	if written.Expect != nil {
		where = written.Expect.Where
	}
	entry := d.repeated(plan.Resource, parent, where)
	if entry == nil {
		c.fails = "the baseline has no entry with repeat for the resource " + plan.Resource + " that expect would hold, to make more objects from"
		return c
	}
	paging := d.pagingOf(op)
	if paging.Name() == "" {
		c.fails = "nothing tells which parameter leads to a page; harness.yaml says it under pages"
		return c
	}
	more := *entry
	more.Repeat = plan.Repeat
	c.seed = &contract.Scenario{APIVersion: d.baseline.APIVersion, Kind: d.baseline.Kind, Extends: kit.Baseline,
		Metadata: contract.ScenarioMetadata{Name: "paginated", Description: "More objects than fit on one page"},
		State:    map[string][]contract.StateEntry{plan.Resource: {more}}}
	expect := contract.CaseExpect{Resource: plan.Resource, Parent: parent, Where: where, At: place}
	var links []*link
	c.run = func(ctx context.Context, c *caller) error {
		for range 2 { // the order has to be the same
			if err := d.follow(ctx, c, op, written.Params, plan); err != nil {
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
		if o.err != nil {
			return "the client has an error: " + errorText(o.err)
		}
		_, calls := o.of(op.ID)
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
		held, err := d.expected(&expect, o.state)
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

// follow walks through the pages as the binding reports them.
func (d *driver[C]) follow(ctx context.Context, c *caller, op contract.ScopeOperation, params map[string]any, plan *contract.CasePaginate) error {
	paging := d.pagingOf(op)
	if paging.Size != "" { // or else the vendor's pages have one size
		params = merged(params, map[string]any{paging.Size: plan.PageSize})
	}
	for range plan.Repeat + 10 { // a next page that never ends does not hold the run up
		out, err := c.call(ctx, op.ID, params)
		if err != nil || out.Next == "" {
			return err
		}
		params = merged(params, map[string]any{paging.Name(): out.Next})
	}
	return errors.New("the list does not end")
}

// countPages wants every page of a list, and more than one: with one page nothing would be shown.
func countPages(held, size, followed int) string {
	switch want := (held + size - 1) / size; {
	case want < 2:
		return fmt.Sprintf("the emulator holds %d objects for the list, which is one page only: paginate has to seed more of them", held)
	case followed != want:
		return fmt.Sprintf("the client follows %d pages, and there are %d", followed, want)
	}
	return ""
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
