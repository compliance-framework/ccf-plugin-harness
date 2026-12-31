package policyrepo

import (
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/internal/refaws"
)

// A plan for AWS can have the statuses that awsJson sends, and a refusal is a 400 there. What is tried is what the codes mean.
func TestAVendorOfAWS(t *testing.T) {
	v, err := VendorOf(refaws.Contract)
	if err != nil {
		t.Fatal(err)
	}
	// ListTagsForLocker has two errors for something that is not there, so 404 is not tried, although the plan has it.
	for _, want := range []string{"DescribeLocker (", "ListLockers (", "ListTagsForLocker ("} {
		i := slices.IndexFunc(v.Operations, func(op string) bool { return strings.HasPrefix(op, want) })
		if i < 0 || !strings.Contains(v.Operations[i], "401, 403") || strings.Contains(v.Operations[i], "404") != (want == "DescribeLocker (") {
			t.Errorf("got %v", v.Operations)
		}
	}
	fail := text(Fail, "x", nil, v)
	if !strings.Contains(fail, "state:\n  locker:\n") { // a region has nothing that a policy looks at
		t.Errorf("got %s", fail)
	}
}
