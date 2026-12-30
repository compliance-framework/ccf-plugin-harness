package report

import (
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// A test that compares in memory gets every record with its values, whatever the files have.
func TestKeep(t *testing.T) {
	for level := range levelNames {
		kept := 0
		w, _ := newWriter(t, at(level), func(o *Options) {
			o.Keep = func(r *contract.Record) {
				if r.Request.Values != nil && r.Seq == kept+1 {
					kept++
				}
			}
		})
		if mixedRun(t, w); kept != 14 {
			t.Errorf("%s: %d records with values were handed out", level, kept)
		}
	}
}
