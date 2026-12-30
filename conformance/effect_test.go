package conformance

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// An emulator that ignores a filter can still repeat it, or write something of its own beside the list.
func TestWhatIsAnEffect(t *testing.T) {
	list, one := &contract.CaseExpect{Resource: "member"}, &contract.CaseExpect{Resource: "member", Key: "1"}
	for name, tc := range map[string]struct {
		expect *contract.CaseExpect
		a, b   string
		want   bool
		fails  string
	}{
		"other objects":           {list, `[{"id": 1}]`, `[{"id": 1}, {"id": 2}]`, true, ""},
		"another order":           {list, `{"items": [1, 2]}`, `{"items": [2, 1]}`, true, ""},
		"none":                    {list, `{"items": [], "a": 1}`, `{"items": [1], "a": 1}`, true, ""},
		"another object":          {one, `{"id": 1, "role": "a"}`, `{"id": 1, "role": "b"}`, true, ""},
		"the same":                {list, `{"items": [1, {"a": 2}]}`, `{"items": [1.0, {"a": 2}]}`, false, ""},
		"the filter, or null":     {list, `{"items": [1], "role": "admin"}`, `{"items": [1], "role": null}`, false, ""},
		"the filter, or nothing":  {list, `{"items": [1], "filters": {"role": "admin"}}`, `{"items": [1], "filters": {}}`, false, ""},
		"a link of a query alone": {list, `{"items": [1], "self": "?role=admin"}`, `{"items": [1], "self": ""}`, false, ""},
		"the query as a text":     {list, `{"items": [1], "query": "role=admin"}`, `{"items": [1], "query": ""}`, false, ""},
		"the filter in a list":    {list, `{"items": [1], "filters": {"role": ["admin"]}}`, `{"items": [1], "filters": {"role": []}}`, false, ""},
		"an id of the request":    {list, `{"items": [1], "meta": {"request_id": "a"}}`, `{"items": [1], "meta": {"request_id": "b"}}`, false, ""},
		"a total":                 {list, `{"items": [1], "total": 1}`, `{"items": [1], "total": 2}`, false, ""},
		"no list":                 {list, `{"items": [1]}`, `{"message": "x"}`, false, "has 0 lists"},
		"no JSON":                 {list, `[1]`, `x`, false, "is not JSON"},
	} {
		bodies := []string{tc.a, tc.b}
		reason, err := effect("role", "without role", pairOf(tc.expect), []byte(tc.a), []byte(tc.b), func(side int) ([]byte, error) { return []byte(bodies[side]), nil })
		if got := reason == "" && err == nil; got != tc.want || (err == nil) != (tc.fails == "") || err != nil && !strings.Contains(err.Error(), tc.fails) {
			t.Errorf("%s: %q, %v", name, reason, err)
		}
	}
}

func pairOf(expect *contract.CaseExpect) [2]contract.OperationCases {
	return [2]contract.OperationCases{{Expect: expect}, {Expect: expect}}
}

// What an emulator changes by itself from call to call is no effect of a parameter.
func TestAnAnswerThatChangesByItself(t *testing.T) {
	const same, order, others = "the answer has the same objects without role, so", "the same request gives them in another order each time", "the same request gives other objects each time"
	for name, tc := range map[string]struct {
		answers func(n, side int) string // the nth
		want    string
	}{
		"turned with each call":       {func(n, _ int) string { return []string{`[1, 2]`, `[2, 1]`}[n%2] }, order},
		"turned late":                 {func(n, _ int) string { return map[bool]string{true: `[2, 1]`, false: `[1, 2]`}[n == 1 || n > 4] }, order},
		"by chance":                   {func(_, _ int) string { return []string{`[1, 2]`, `[2, 1]`}[rand.IntN(2)] }, "s"},
		"sorted":                      {func(_, side int) string { return []string{`[1, 2]`, `[2, 1]`}[side] }, ""},
		"a filter, in any order":      {func(n, side int) string { return []string{`[1, 2]`, `[2, 1]`, `[1]`, `[1]`}[2*side+n%2] }, ""},
		"another filter":              {func(n, side int) string { return []string{`[1, 2]`, `[2, 1]`, `[1, 3]`, `[3, 1]`}[2*side+n%2] }, ""},
		"a time in each":              {func(n, _ int) string { return fmt.Sprintf(`[{"id": 1, "at": %d}]`, n) }, others},
		"a time in each, and fewer":   {func(n, side int) string { return []string{fmt.Sprintf(`[{"at": %d}]`, n), `[]`}[side] }, ""},
		"another number, as it likes": {func(n, _ int) string { return []string{`[1]`, `[1, 2]`, `[1, 2, 3]`}[n%3] }, others},
		"the same one twice":          {func(_, side int) string { return []string{`[1, 1, 2]`, `[1, 2, 2]`}[side] }, ""},
		"nothing":                     {func(_, _ int) string { return `[1, 2]` }, same},
	} {
		n := -1
		answer := func(side int) ([]byte, error) { n++; return []byte(tc.answers(n, side)), nil }
		a, _ := answer(0)
		b, _ := answer(1)
		reason, err := effect("role", "without role", pairOf(&contract.CaseExpect{Resource: "member"}), a, b, answer)
		if err != nil || (reason == "") != (tc.want == "") || !strings.Contains(reason, tc.want) {
			t.Errorf("%s: %q, %v", name, reason, err)
		}
	}
	gone := func(int) ([]byte, error) { return nil, errors.New("gone") }
	if _, err := effect("role", "", pairOf(&contract.CaseExpect{Resource: "member"}), []byte(`[1]`), []byte(`[2]`), gone); err == nil {
		t.Error("a call that fails shows nothing")
	}
}
