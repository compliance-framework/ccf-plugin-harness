package conformance

import (
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// effect compares the two answers of a pair. It is empty when a parameter has one: they have other objects, or have them
// in another order: those that expect points at. What stands beside them can repeat the request, or have a number or a
// time of its own, in an emulator that ignores the parameter. An emulator can do all that by itself too, from call to
// call, as with objects from a map, so ask gives the answer to one of the two requests again: what the same request
// changes shows nothing. name is the parameter's, and other says what the second request has in its place.
func effect(name, other string, pair [2]contract.OperationCases, a, b []byte, ask func(side int) ([]byte, error)) (string, error) {
	first, err := objects(pair[0], a)
	if err != nil {
		return "", err
	}
	second, err := objects(pair[1], b)
	if err != nil {
		return "", err
	}
	again := func(side int) ([]any, error) {
		body, err := ask(side)
		if err != nil {
			return nil, err
		}
		return objects(pair[side], body)
	}
	repeated, err := again(0)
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
			if is, err := again(side); err != nil {
				return "", err
			} else if !inOrder(was, is) {
				return "the answer has the same objects " + other + ", and the same request gives them in another order each time, so nothing shows that it has an effect", nil
			}
		}
	}
	return "", nil
}

func objects(of contract.OperationCases, body []byte) ([]any, error) {
	v, err := decoded(body)
	if err != nil {
		return nil, errNoJSON
	}
	items, _, err := itemsOf(v, of.Expect)
	return items, err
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
