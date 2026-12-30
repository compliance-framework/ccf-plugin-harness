package page

import (
	"math"
	"net/url"
	"testing"
)

func TestWindow(t *testing.T) {
	for in, want := range map[[3]int][3]int{ // total, number, size: from, to, last
		{5, 1, 2}: {0, 2, 3}, {5, 3, 2}: {4, 5, 3}, {5, 4, 2}: {5, 5, 3}, {4, 2, 2}: {2, 4, 2}, {0, 1, 2}: {0, 0, 1}, {3, 1, 30}: {0, 3, 1},
		{5, 0, 2}: {0, 2, 3}, {5, math.MaxInt, 2}: {5, 5, 3}, {5, math.MaxInt/2 + 2, 2}: {5, 5, 3}, {5, 2, math.MaxInt}: {5, 5, 1}, {5, 1, math.MaxInt}: {0, 5, 1}, {0, 2, math.MaxInt}: {0, 0, 1},
	} {
		if from, to, last := Window(in[0], in[1], in[2]); [3]int{from, to, last} != want {
			t.Errorf("%v: got %d %d %d, want %v", in, from, to, last, want)
		}
	}
}

func TestLinks(t *testing.T) {
	q := url.Values{"per_page": {"2"}, "role": {"a b"}}
	link := func(n, rel string) string {
		return `<http://x/a?page=` + n + `&per_page=2&role=a+b>; rel="` + rel + `"`
	}
	for number, want := range map[int]string{
		1: link("2", "next") + ", " + link("3", "last"),
		2: link("1", "prev") + ", " + link("3", "next") + ", " + link("3", "last") + ", " + link("1", "first"),
		3: link("2", "prev") + ", " + link("1", "first"),
		9: link("3", "prev") + ", " + link("1", "first"),
	} {
		if got := Links("http://x/a", q, "page", number, 3, 1); got != want {
			t.Errorf("page %d:\n got %s\nwant %s", number, got, want)
		}
	}
	if got := Links("http://x/a", q, "page", 1, 1, 1); got != "" {
		t.Errorf("the only page has %s", got)
	}
	if got := Next("http://x/a", url.Values{"after": {"old"}}, "after", "c="); got != `<http://x/a?after=c%3D>; rel="next"` || Next("http://x/a", nil, "after", "") != "" {
		t.Errorf("got %s", got)
	}
}

func TestCursors(t *testing.T) {
	c := NewCursors()
	for _, offset := range []int{0, 1, 1 << 40} {
		if got, ok := c.Read(c.Write(offset)); !ok || got != offset {
			t.Errorf("%d reads as %d, %v", offset, got, ok)
		}
	}
	good := c.Write(2)
	for _, bad := range []string{"", "2", good[1:], "A" + good, NewCursors().Write(2), string(good[0]^1) + good[1:]} {
		if _, ok := c.Read(bad); ok {
			t.Errorf("%q is accepted", bad)
		}
	}
}
