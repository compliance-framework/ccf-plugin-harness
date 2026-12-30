package conformance

import (
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func TestCountPages(t *testing.T) {
	t.Parallel()
	for in, want := range map[[3]int]string{{5, 2, 3}: "", {4, 2, 2}: "", {5, 2, 2}: "follows 2 pages, and there are 3", {2, 2, 1}: "one page only", {0, 2, 1}: "one page only"} {
		if got := countPages(in[0], in[1], in[2]); (got == "") != (want == "") || !strings.Contains(got, want) {
			t.Errorf("%v: %q, want %q", in, got, want)
		}
	}
}

// What the emulator refuses to hold fails its case, and not the run.
func TestASeedThatIsRefused(t *testing.T) {
	t.Parallel()
	d, _ := started(t)
	seed := *d.baseline
	seed.Extends = "baseline"
	seed.State = map[string][]contract.StateEntry{"team": {{Key: "none", Remove: true}}}
	o, err := d.runCase(t.Context(), testCase{id: "x", op: "orgs/get", seed: &seed})
	if err != nil || !strings.Contains(o.broken, "the emulator refuses the seed") {
		t.Errorf("got %+v, %v", o, err)
	}
	if got := d.caseResult(testCase{id: "x"}, o); got.Result != failed || got.Reason != d.show(o.broken) {
		t.Errorf("got %+v", got)
	}
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}
}
