package conformance_test

import (
	"context"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
)

// A binding that lists, and then asks for the details of what it found, is right: the last call of a case is of another
// operation then.
func TestDetailsAfterAList(t *testing.T) {
	t.Parallel()
	s := ofRefemu()
	details := map[string]func(ctx context.Context, c client) error{
		"orgs/list-members": func(ctx context.Context, c client) error {
			_, _, err := c.Organizations.Get(ctx, "example-org")
			return err
		},
	}
	for op, ask := range details {
		list := s.Bindings[op]
		s.Bindings[op] = func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
			out, err := list(ctx, c, in)
			if err != nil {
				return out, err
			}
			return out, ask(ctx, c)
		}
	}
	result, fails, reasons := execute(t, s)
	if len(fails)+len(reasons) > 0 {
		t.Errorf("got %v, %q", fails, reasons)
	}
	shown := map[string]bool{}
	for _, c := range result.Cases {
		shown[c.ID] = true
	}
	for _, id := range []string{"orgs/list-members/effect/filter"} {
		if !shown[id] {
			t.Errorf("there is no case %s", id)
		}
	}
}
