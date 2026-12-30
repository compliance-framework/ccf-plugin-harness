package conformance

import (
	"cmp"
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// effect compares the two answers of a pair. It is empty when a parameter has one: they have other objects, or have them
// in another order: those that expect points at. What stands beside them can repeat the request, or have a number or a
// time of its own, in an emulator that ignores the parameter. An emulator can do all that by itself too, from call to
// call, as with objects from a map, so ask gives the objects of one of the two requests, and those that it has when it is made
// again: what the same request changes shows nothing. name is the parameter's, and other says what the second request has in
// its place.
func effect(name, other string, ask func(side int, again bool) ([]any, error)) (string, error) {
	first, err := ask(0, false)
	if err != nil {
		return "", err
	}
	second, err := ask(1, false)
	if err != nil {
		return "", err
	}
	repeated, err := ask(0, true)
	if err != nil {
		return "", err
	}
	inOrder := func(x, y []any) bool { return slices.EqualFunc(x, y, equalValue) }
	switch {
	case len(first) != len(second) && len(first) == len(repeated):
		return "", nil
	case !sameSet(first, repeated):
		return "the same request gives other objects each time, so nothing shows that " + name + " has an effect", nil
	case !sameSet(first, second):
		return "", nil
	case inOrder(first, second):
		return "the answer has the same objects " + other + ", so nothing shows that it has an effect. One that changes only what stands beside them is listed under unchecked, with the reason", nil
	}
	const rounds = 8 // two objects have one of two orders, and chance gives the same one again and again
	for range rounds {
		for side, was := range [][]any{first, second} {
			if is, err := ask(side, true); err != nil {
				return "", err
			} else if !inOrder(was, is) {
				return "the answer has the same objects " + other + ", and the same request gives them in another order each time, so nothing shows that it has an effect", nil
			}
		}
	}
	return "", nil
}

// objects are those of one answer that expect points at.
func (d *driver[C]) objects(op contract.ScopeOperation, expect *contract.CaseExpect, answer exchange) ([]any, error) {
	v, err := decoded(answer.body)
	if err != nil {
		return nil, errNoJSON
	}
	items, _, err := itemsOf(v, expect, d.instead(op, expect)...)
	return items, err
}

// wholeList asks for a list page by page. held is how many objects of its resource there are. That a list ends is the matter
// of the case paginated.
func (d *driver[C]) wholeList(op contract.ScopeOperation, of contract.OperationCases, held int, call func(map[string]any) (exchange, error)) ([]any, error) {
	paging, params := d.pagingOf(op, of.Expect), of.Params
	var out []any
	for walk := (progress{held: held}); ; {
		page, err := call(params)
		if err != nil {
			return nil, ownError(errorText(err))
		}
		items, err := d.objects(op, of.Expect, page)
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
		next := cmp.Or(d.nextIn(op, of.Expect, page), page.given)
		if !walk.goesOn(len(items)) || next == "" || !d.leadsOn(op, of.Expect, page) {
			return out, nil
		}
		params = merged(params, map[string]any{paging.Name(): next})
	}
}

// sameSet tells whether two lists have the same objects, in whatever order.
func sameSet(a, b []any) bool {
	left := slices.Clone(b)
	for _, one := range a {
		i := slices.IndexFunc(left, func(other any) bool { return equalValue(one, other) })
		if i < 0 {
			return false
		}
		left = slices.Delete(left, i, i+1)
	}
	return len(left) == 0
}
