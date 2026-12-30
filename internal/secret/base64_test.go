package secret

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestInside(t *testing.T) {
	token, short, odd := samples()["GitHub, fine-grained"], samples()["AWS"], samples()["Azure"] // the last one has a ~, which is a + in base64
	if token == "" || short == "" || odd == "" {
		t.Fatal("there is no such sample")
	}
	const more = "~~~???>>>\xff\xfe" // in the two alphabets it differs
	for coding, encode := range map[string]func([]byte) string{
		"standard": base64.StdEncoding.EncodeToString, "without padding": base64.RawStdEncoding.EncodeToString,
		"for addresses": base64.URLEncoding.EncodeToString, "for addresses, without padding": base64.RawURLEncoding.EncodeToString,
	} {
		for _, plain := range []string{token, short, odd, "." + odd, ".." + odd, more + " " + token, "user:" + token, "\x00" + token + "\x00" + more, token + "\n"} {
			in := encode([]byte(plain))
			for place, text := range map[string]string{
				"alone": in, "behind a word": "Basic " + in, "in JSON": `{"a":"` + in + `"}`, "with something behind it": in + ".", "in an address": "?a=" + in + "&b=c",
				"in lines":         in[:16] + "\r\n" + in[16:],
				"in lines of JSON": in[:16] + `\n` + in[16:],
				"in JSON of PHP":   strings.ReplaceAll(in, "/", `\/`),
				"in a form":        strings.NewReplacer("+", "%2B", "/", "%2F", "=", "%3D").Replace(in),
				"in another form":  strings.NewReplacer("+", "%2b", "/", "%2f", "=", "%3d").Replace(in),
			} {
				if !Inside(text, Found) {
					t.Errorf("%s, %s: %q is not found in %q", coding, place, plain, text)
				}
				got := MaskInside("before! "+text+" !after", Anywhere)
				if Inside(got, Anywhere) || !strings.HasPrefix(got, "before! ") || !strings.HasSuffix(got, " !after") || !strings.Contains(got, Redacted) {
					t.Errorf("%s, %s: masked as %q", coding, place, got)
				}
			}
			for _, prefix := range []string{"/", "/things/", "id-", "key_", "abcd"} {
				if strings.TrimRight(MaskInside(prefix+in, Anywhere), "=") != Redacted {
					t.Errorf("%s: behind %s it stays", coding, prefix)
				}
			}
		}
		two := encode([]byte(encode([]byte(token))))
		if Inside(two, Found) || MaskInside(two, Anywhere) != two {
			t.Errorf("%s: it is found in two levels", coding)
		}
	}
	for _, text := range []string{"", "AAAA", token, "/repos/review-checklist-2026.security-baseline-v2.md", strings.Repeat("a", 23), base64.StdEncoding.EncodeToString([]byte("a text about ghp_ and what stands behind it")), "%", `\`, "%2", strings.Repeat("a%2", 30), strings.Repeat(`a\`, 30)} {
		if Inside(text, Found) || MaskInside(text, Anywhere) != text {
			t.Errorf("%q is taken for a secret", text)
		}
	}
	// Every place is looked at, and only what has it goes.
	other := base64.StdEncoding.EncodeToString([]byte("nothing of interest at all"))
	if got := MaskInside(other+" "+base64.RawStdEncoding.EncodeToString([]byte(token))+" "+other, Anywhere); got != other+" "+Redacted+" "+other {
		t.Errorf("got %q", got)
	}
}

func FuzzInside(f *testing.F) {
	f.Add("a%2Bb\\n" + strings.Repeat("A", 30))
	f.Fuzz(func(t *testing.T, text string) {
		if got := MaskInside(text, func(string) bool { return false }); got != text {
			t.Errorf("%q became %q", text, got)
		}
		Inside(text, Found)
	})
}
