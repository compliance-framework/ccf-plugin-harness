package said

import (
	"errors"
	"testing"
)

func TestShow(t *testing.T) {
	text := "/a/" + Name("b") + " is " + Value("x\ny") + ", and " + Value(3) + " " + Error(errors.New("no "+Value("z")))
	for withValues, want := range map[bool]string{
		true: "/a/b is x\ny, and 3 no z (*errors.errorString)", false: "/a/* is [value], and [value] [value] (*errors.errorString)",
	} {
		if got := Show(text, withValues); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if got := Show("nothing", false); got != "nothing" {
		t.Errorf("got %q", got)
	}
}
