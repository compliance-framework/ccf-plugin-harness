package jwt

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
)

// A dot can be escaped in an address, there more than once, or in JSON.
var dots = regexp.MustCompile(`\.|%(?:25)*2[Ee]|\\u002[Ee]`)

// Found gives every JWT that stands in a text, whoever signed it and whatever is wrong with it: three parts, of which the
// first is a JSON object with alg. A name with two dots is none.
func Found(text string) (out []string) {
	each(text, func(from, to int) { out = append(out, dots.ReplaceAllString(text[from:to], ".")) })
	return out
}

// Replace puts something in the place of every JWT that Found gives.
func Replace(text, by string) string {
	var out strings.Builder
	done := 0
	each(text, func(from, to int) {
		out.WriteString(text[done:from] + by)
		done = to
	})
	return out.String() + text[done:]
}

func each(text string, found func(from, to int)) {
	first := nextDot(text, 0)
	for done := 0; first != nil; {
		second := nextDot(text, first[1])
		if second == nil {
			return
		}
		header := strings.TrimRight(text[done:first[0]], "=")
		header = header[len(strings.TrimRightFunc(header, inPart)):]
		if strings.TrimLeftFunc(text[first[1]:second[0]], func(r rune) bool { return r == '=' || inPart(r) }) == "" {
			if at := headerIn(header); at >= 0 {
				rest := text[second[1]:]
				end := len(text) - len(strings.TrimLeftFunc(rest, func(r rune) bool { return r != '+' && r != '/' && inPart(r) }))
				found(done+strings.LastIndex(text[done:first[0]], header)+at, end)
				done, second = end, nextDot(text, end)
			}
		}
		done, first = max(done, first[1]), second // the second part can be the header of another
	}
}

// nextDot is where the next dot begins and ends. Most of a long text has none, so nothing is tried in it.
func nextDot(text string, from int) []int {
	for from < len(text) {
		at := strings.IndexAny(text[from:], `.%\`)
		if at < 0 {
			return nil
		}
		from += at
		if loc := dots.FindStringIndex(text[from:min(len(text), from+longestDot)]); loc != nil && loc[0] == 0 {
			return []int{from, from + loc[1]}
		}
		from++
	}
	return nil
}

// longestDot is enough for one that is escaped four times.
const longestDot = 12

// parts are the letters of a part. The other alphabet of base64 is none of a JWT, and some libraries read it.
var parts = func() (out [128]bool) {
	for _, c := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_" {
		out[c] = true
	}
	return out
}()

func inPart(r rune) bool { return r < 128 && parts[r] }

var urlAlphabet = strings.NewReplacer("+", "-", "/", "_")

// headerIn is where a header begins in what stands before a dot: a word can hang on to it, or the end of an escape. It is a
// JSON object, so what follows its { makes the second letter one of two.
func headerIn(text string) int {
	text = urlAlphabet.Replace(text)
	for i := range text {
		if (strings.HasPrefix(text[i:], "ew") || strings.HasPrefix(text[i:], "ey")) && isHeader(text[i:]) {
			return i
		}
	}
	return -1
}

// isHeader tells whether a part begins with a JSON object that names an algorithm. It ends the reading where the JSON does.
func isHeader(part string) bool {
	var header map[string]json.RawMessage
	if json.NewDecoder(base64.NewDecoder(base64.RawURLEncoding, strings.NewReader(part))).Decode(&header) != nil {
		return false
	}
	for name := range header {
		if strings.EqualFold(name, "alg") { // as Go reads it, and others
			return true
		}
	}
	return false
}
