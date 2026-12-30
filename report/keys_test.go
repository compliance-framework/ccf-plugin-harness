package report

import (
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// An API key is hidden at every level, in a header of its own and in the query.
func TestKeysAreHidden(t *testing.T) {
	for level := range levelNames {
		w, dir := newWriter(t, at(level), func(o *Options) { o.SignIn.Keys = map[string]string{"X-Key": "", contract.InQuery("k"): ""} })
		add(t, w, exchange("orgs/get", contract.OK, func(e *Exchange) {
			e.Request.RawQuery = "k=zqMine&page=1"
			e.Request.Header.Set("X-Key", "zqMine")
		}))
		for name, text := range filesOf(t, dir) {
			if strings.Contains(text, "zqMine") {
				t.Errorf("%s: %s has it: %s", level, name, text)
			}
		}
	}
}
