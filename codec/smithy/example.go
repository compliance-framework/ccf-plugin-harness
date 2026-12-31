package smithy

import (
	"slices"
	"strings"
)

// Example makes up an answer of a scoped operation from the shapes of its output, in the plain form. Everything in it is there but
// for what repairs names.
func (c *Codec) Example(op string) (example map[string]any, repairs []string, ok bool) {
	if _, scoped := c.operations[op]; !scoped {
		return nil, nil, false
	}
	next := strings.TrimPrefix(c.Paging(op).Next, "/")
	var left []string
	v, _ := c.makeUp(c.model.Operations[op].Output, "", nil, &left)
	example, _ = v.(object)
	if delete(example, next); len(example) == 0 {
		return nil, nil, false
	}
	repairs = []string{"every value is made up from the shapes of the model"}
	if left = slices.DeleteFunc(left, func(at string) bool { return at == "/"+next }); len(left) > 0 {
		repairs = append(repairs, "left out, because nothing is known that fits: "+strings.Join(left, ", "))
	}
	return example, repairs, true
}
