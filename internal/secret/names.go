package secret

import (
	"slices"
	"strings"
	"unicode"
)

// speaking are the words that a name has when its value is a credential, or is a part of one.
var speaking = []string{
	"key", "secret", "token", "signature", "sig", "sign", "session", "sess", "sid", "auth", "oauth", "bearer", "cookie", "cred", "otp",
	"authorization", "authentication", "password", "passwd", "passphrase", "passcode", "pass", "pat", "pwd", "credential", "assertion", "jwt",
}

// whole are the ones that end too many other words: a design, a side, a format as in spat, a bypass, what is
// sacred.
var whole = []string{"sid", "sig", "sign", "pat", "pass", "cred"}

// Speaks tells whether the name of a variable in the environment says that its value is a credential. A word of it is one
// of those above, also with a number or an s behind it, or ends with one, as in applicationkey. It is generous:
// --keep-env hands a variable over that was held back without need.
func Speaks(name string) bool {
	var spaced strings.Builder
	last := ' '
	for _, c := range name {
		if unicode.IsUpper(c) && unicode.IsLower(last) {
			spaced.WriteByte(' ')
		}
		if last = c; !unicode.IsLetter(c) && !unicode.IsDigit(c) {
			c = ' '
		}
		spaced.WriteRune(unicode.ToLower(c))
	}
	words := strings.Fields(spaced.String())
	return slices.ContainsFunc(words, func(word string) bool {
		word = strings.TrimRight(word, "0123456789")
		one := strings.TrimSuffix(word, "s")
		return slices.Contains(speaking, word) || slices.Contains(speaking, one) || strings.Contains(word, "session") || slices.ContainsFunc(speaking, func(s string) bool {
			return !slices.Contains(whole, s) && (strings.HasSuffix(word, s) || strings.HasSuffix(one, s))
		})
	})
}
