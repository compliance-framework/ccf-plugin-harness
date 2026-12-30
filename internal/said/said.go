// Package said has texts in which a value can stand, such as why a case of a suite failed. Whether anybody sees the value
// is decided once, where the text is written.
package said

import (
	"fmt"
	"regexp"
	"strings"
)

// The runes around a value and around a name. Unicode keeps them for private use, so a text has none of its own.
const (
	value = "\uE000"
	name  = "\uE001"
	end   = "\uE002"
)

// Value puts a value into a text.
func Value(v any) string { return value + clean(v) + end }

// Name puts a name that nothing declares into a text: an object can have data as its names.
func Name(n string) string { return name + clean(n) + end }

func clean(v any) string {
	return strings.NewReplacer(value, "", name, "", end, "").Replace(fmt.Sprint(v))
}

var stood = regexp.MustCompile("[" + value + name + "][^" + end + "]*" + end)

// Hidden stands where a value was, and * where a name was.
const Hidden = "[value]"

// Show gives a text with its values, or with a word in their place.
func Show(text string, withValues bool) string {
	return stood.ReplaceAllStringFunc(text, func(s string) string {
		switch {
		case withValues:
			return strings.TrimSuffix(s[len(value):], end)
		case strings.HasPrefix(s, name):
			return "*"
		}
		return Hidden
	})
}

// Error is the text of an error that somebody else made: what it says, which can repeat anything that was sent, and its type.
func Error(err error) string { return fmt.Sprintf("%s (%T)", Value(err), err) }
