package protobuf

import (
	"regexp"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
)

// maxFindings is how many an exchange can have. Whoever has so many has read enough of them.
const maxFindings = 1000

type findings struct {
	list []codec.Finding
	seen map[codec.Finding]bool // with the numbers of items made one
}

var listIndex = regexp.MustCompile(`/[0-9]+(/|$)`)

// add leaves out a finding that is there already for another item of the same list, because the hundred items of a page
// have the same fault.
func (f *findings) add(kind, at, rule string) {
	if at == "" {
		at = "body"
	}
	if limit := limits[rule]; limit != "" { // it is no fault then
		kind, rule = codec.OverLimit, limit
	}
	plain := codec.Finding{Kind: kind, At: listIndex.ReplaceAllString(listIndex.ReplaceAllString(at, "/:$1"), "/:$1"), Rule: rule}
	if f.seen[plain] || len(f.list) >= maxFindings {
		return
	}
	if f.seen == nil {
		f.seen = map[codec.Finding]bool{}
		for _, one := range f.list { // those that were there before the first one was added
			f.seen[one] = true
		}
	}
	f.seen[plain] = true
	f.list = append(f.list, codec.Finding{Kind: kind, At: at, Rule: rule})
}
