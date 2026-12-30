package secret

import (
	"encoding/base64"
	"strings"
)

// shortest is the length in base64 of what is long enough to be a credential: 18 bytes and more.
const shortest = 24

// Inside tells whether something that is tells of a text stands in the base64 of another text: in either alphabet, with
// padding or without, and also where a word or a path hangs on to its beginning. It looks one level deep.
func Inside(text string, is func(string) bool) bool {
	return runs(text, func(from, to int) bool { return holds(text[from:to], is) })
}

// MaskInside takes out of a text all base64 that has such a thing in it.
func MaskInside(text string, is func(string) bool) string {
	var out strings.Builder
	done := 0
	runs(text, func(from, to int) bool {
		if holds(text[from:to], is) {
			out.WriteString(text[done:from] + Redacted)
			done = to
		}
		return false
	})
	return out.String() + text[done:]
}

// alphabet has the letters of base64 as the standard one, and 0 for all other bytes.
var alphabet = func() (out [256]byte) {
	for _, c := range []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") {
		out[c] = c
	}
	out['-'], out['_'] = '+', '/'
	return out
}()

// joint is what can stand within base64 without a part in it, or in the place of a letter: the end of a line, as it is or as
// JSON has it, and an escaped +. Base64 that was cut there would lack the end of what it holds. A / needs no such care: it
// has the place of a ? or of what is no ASCII, and no credential has one.
func joint(text string) (size int, letter byte) {
	switch {
	case text[0] == '\r' || text[0] == '\n':
		return 1, 0
	case strings.HasPrefix(text, `\n`) || strings.HasPrefix(text, `\r`):
		return 2, 0
	case strings.HasPrefix(text, "%2B") || strings.HasPrefix(text, "%2b"):
		return 3, '+'
	}
	return 0, 0
}

// runs gives each place of a text that can be base64 and is long enough, until found is true.
func runs(text string, found func(from, to int) bool) bool {
	for i := 0; i < len(text); i++ {
		if alphabet[text[i]] == 0 {
			continue
		}
		from, to, letters := i, i, 0
		for i < len(text) {
			if alphabet[text[i]] != 0 {
				i++
				to, letters = i, letters+1
				continue
			}
			size, letter := joint(text[i:])
			if size == 0 {
				break
			}
			if i += size; letter != 0 {
				to, letters = i, letters+1
			}
		}
		if letters >= shortest && found(from, to) {
			return true
		}
	}
	return false
}

// holds reads a place in base64. What hangs on to its beginning moves the letters of all the rest, so it is read from each
// of the first four.
func holds(run string, is func(string) bool) bool {
	letters := make([]byte, 0, len(run))
	for i := 0; i < len(run); i++ {
		if letter := alphabet[run[i]]; letter != 0 {
			letters = append(letters, letter)
			continue
		}
		size, letter := joint(run[i:])
		if i += size - 1; letter != 0 {
			letters = append(letters, letter)
		}
	}
	data := make([]byte, base64.RawStdEncoding.DecodedLen(len(letters)))
	for from := range 4 {
		n, _ := base64.RawStdEncoding.Decode(data, letters[from:]) // one letter too many at the end is an error, and all before it is there
		if is(string(data[:n])) {
			return true
		}
	}
	return false
}
