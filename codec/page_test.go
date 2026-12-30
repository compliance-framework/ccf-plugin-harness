package codec

import (
	"net/url"
	"testing"
	"time"
)

// A filter keeps all that it says but for its points in time, however these are written.
func TestTimes(t *testing.T) {
	first := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	of := func(filter string) string { return ListOf("/a", url.Values{"filter": {filter}, "role": {"x"}}, nil) }
	for name, tc := range map[string]struct {
		a, b string
		same bool
		far  time.Duration
	}{
		"a time":                   {"after 2026-12-28T10:00:00Z", "after 2026-12-28T10:00:05Z", true, 5 * time.Second},
		"with a fraction":          {"2026-12-28T10:00:00.123Z", "2026-12-28T10:00:01Z", true, time.Second},
		"with a space":             {"x > 2026-12-28 10:00:00", "x > 2026-12-28 10:01:00", true, time.Minute},
		"as AWS has it":            {"20261228T100000Z", "20261228T100001Z", true, time.Second},
		"another zone":             {"2026-12-28T10:00:00Z", "2026-12-28T10:00:00+02:00", false, 0},
		"seconds, by their name":   {"created>1798452000", "created>1798452003", true, 3 * time.Second},
		"a number":                 {"account=1798452000", "account=1798452003", false, 0},
		"another word":             {"after 2026-12-28T10:00:00Z", "before 2026-12-28T10:00:00Z", false, 0},
		"a day, which is no point": {"2026-12-28", "2026-12-29", false, 0},
	} {
		a, x := Times(of(tc.a))
		b, y := Times(of(tc.b))
		if (a == b) != tc.same {
			t.Errorf("%s: %q and %q", name, a, b)
		}
		if tc.same && (len(x) != 1 || len(y) != 1 || y[0].Sub(x[0]).Abs() != tc.far) {
			t.Errorf("%s: %v and %v", name, x, y)
		}
	}
	if _, at := Times(ListOf("/a", url.Values{"since": {"1798452000000"}}, []byte(`{"until": "2026-12-28T10:00:00Z"}`))); len(at) != 2 || !at[0].Equal(first) || !at[1].Equal(first) {
		t.Errorf("got %v", at)
	}
}
