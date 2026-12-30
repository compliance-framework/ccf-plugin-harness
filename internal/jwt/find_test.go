package jwt

import (
	"encoding/base64"
	"slices"
	"strings"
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

// A text in which a header could begin at every second letter is read as fast as others. It took nine seconds for a quarter
// of a megabyte.
func TestALongTextIsSearchedFast(t *testing.T) {
	begun := time.Now()
	if got := Found(strings.Repeat("ey", 1<<19) + ".a.a"); got != nil {
		t.Errorf("got %d", len(got))
	}
	if took := time.Since(begun); took > 20*time.Second {
		t.Errorf("it took %v", took)
	}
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
