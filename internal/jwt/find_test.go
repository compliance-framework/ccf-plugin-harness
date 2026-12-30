package jwt

import (
	"encoding/base64"
	"math"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func part(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }

func TestFound(t *testing.T) {
	good := part(`{"alg":"RS256"}`) + "." + part(`{"iss":"a"}`) + "." + part("signature")
	for name, tc := range map[string]struct{ text, want string }{ // want is good when it is empty
		"alone":                    {good, ""},
		"in a sentence":            {"Bearer " + good + ", and more", ""},
		"behind a word":            {"key-" + good, ""},
		"behind an escape":         {`\n` + good, ""},
		"behind names with dots":   {"keys.vendor.example." + good, ""},
		"behind one such name":     {"key." + good, ""},
		"in a cookie":              {"a=b; session=" + good + "; c=d", ""},
		"in a path":                {"/things/" + good + "/more", ""},
		"in JSON":                  {`{"a":"` + good + `"}`, ""},
		"with escaped dots":        {strings.ReplaceAll(good, ".", "%2E"), ""},
		"with dots escaped twice":  {strings.ReplaceAll(good, ".", "%252e"), ""},
		"with JSON's escape":       {strings.ReplaceAll(good, ".", `\u002e`), ""},
		"with alg none":            {part(`{"alg":"none"}`) + ".e30.", part(`{"alg":"none"}`) + ".e30."},
		"with alg in capitals":     {part(`{"ALG":"HS256"}`) + ".e30.AA", part(`{"ALG":"HS256"}`) + ".e30.AA"},
		"with a space":             {part(`{ "alg":"x"}`) + ".e30.AA", part(`{ "alg":"x"}`) + ".e30.AA"},
		"with a line":              {part("{\r\n\"alg\":\"x\"}") + ".e30.AA", part("{\r\n\"alg\":\"x\"}") + ".e30.AA"},
		"with padding":             {part(`{"alg":"x" }`) + "==.e30=.AA", part(`{"alg":"x" }`) + "==.e30=.AA"},
		"in the other alphabet":    {base64.RawStdEncoding.EncodeToString([]byte(`{"alg":"x","kid":"~~~???"}`)) + ".e30.AA", base64.RawStdEncoding.EncodeToString([]byte(`{"alg":"x","kid":"~~~???"}`)) + ".e30.AA"},
		"with an empty second one": {part(`{"alg":"x"}`) + "..AA", part(`{"alg":"x"}`) + "..AA"},
	} {
		if tc.want == "" {
			tc.want = good
		}
		if got := Found(tc.text); !slices.Equal(got, []string{tc.want}) {
			t.Errorf("%s: got %q", name, got)
		}
		if got := Replace(tc.text, "X"); strings.Contains(got, part(`{"iss":"a"}`)) || !strings.Contains(got, "X") || Found(got) != nil {
			t.Errorf("%s: %q is left", name, got)
		}
	}
	if got := Found(good + " " + good); !slices.Equal(got, []string{good, good}) {
		t.Errorf("two: got %q", got)
	}
	if got := Replace("a "+good+" b "+good, "X"); got != "a X b X" {
		t.Errorf("two: got %q", got)
	}
	for name, text := range map[string]string{
		"nothing":               "",
		"a file":                "/repos/review-checklist-2026.security-baseline-v2.md",
		"a host":                "ewr-datacenter-01.internal-services-prod.example.com",
		"another host":          "key-management-service.production-eu-west-1.example.com",
		"a name that begins so": "eyJobs.vendor.example",
		"an object without alg": part(`{"typ":"JWT"}`) + ".e30.AA",
		"a list":                part(`["alg"]`) + ".e30.AA",
		"two parts":             part(`{"alg":"x"}`) + ".e30",
	} {
		if got := Found(text); got != nil || Replace(text, "X") != text {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// A text in which a header could begin at every second letter is read as fast as others: four times the text takes about four
// times as long, and not sixteen times. How long that is depends on the machine, so two lengths are compared, by the time that
// this process had a processor for.
func TestALongTextIsSearchedFast(t *testing.T) {
	spent := func(size int) time.Duration {
		text := strings.Repeat("ey", size/2) + ".a.a"
		before := processor(t)
		if got := Found(text); got != nil {
			t.Errorf("got %d", len(got))
		}
		return processor(t) - before
	}
	const short = 1 << 15
	least := [2]time.Duration{math.MaxInt64, math.MaxInt64}
	for range 3 {
		least[0], least[1] = min(least[0], spent(short)), min(least[1], spent(4*short))
	}
	if least[1] > 8*least[0] {
		t.Errorf("%d letters took %v, and four times as many took %v", short, least[0], least[1])
	}
}

// processor is how long this process had a processor, which goes on however busy the machine is with others.
func processor(t *testing.T) time.Duration {
	t.Helper()
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		t.Fatal(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

func FuzzFound(f *testing.F) {
	f.Add(part(`{"alg":"x"}`)+".e30.AA", "key-")
	f.Fuzz(func(t *testing.T, text, before string) {
		for _, one := range Found(before + text) {
			if len(strings.Split(one, ".")) != 3 {
				t.Errorf("%q has not three parts", one)
			}
		}
		if len(Found(text)) == 0 && Replace(text, "X") != text {
			t.Errorf("%q changes", text)
		}
	})
}
