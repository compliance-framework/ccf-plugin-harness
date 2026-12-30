package openapi

import (
	"strings"
	"testing"
)

// The texts of a rule are somebody else's, and stand in one line of a terminal.
func TestTheLimitOfARule(t *testing.T) {
	many := make([]any, 14)
	for i := range many {
		many[i] = i
	}
	if got := oneOf(many); got != "0, 1, 2, 3, 4, 5, 6, 7, 8, 9 and 4 more" {
		t.Errorf("got %q", got)
	}
	if got := oneOf([]any{"a", nil}); got != "a, null" {
		t.Errorf("got %q", got)
	}
	if got := printable("a\x1b[2J\nb"+strings.Repeat("c", 20), 10); got != "a [2J bccc..." {
		t.Errorf("got %q", got)
	}
}
