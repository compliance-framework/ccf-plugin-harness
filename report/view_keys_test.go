package report

import (
	"slices"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// The parameter key is a credential for Google. For another vendor it can be anything, and the plan says when it is one.
func TestAParameterThatIsNoKey(t *testing.T) {
	w, dir := newWriter(t, at(Debug))
	add(t, w, exchange("orgs/get", contract.OK, func(e *Exchange) { e.Request.RawQuery = "key=name" }))
	if all, err := Records(dir); err != nil || len(all) != 1 || !slices.Equal(all[0].Request.Values.Query["key"], []string{"name"}) {
		t.Errorf("got %+v, %v", all, err)
	}
}
