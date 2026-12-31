package smithy

import (
	"encoding/json"
	"maps"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/compliance-framework/ccf-plugin-harness/internal/awsmodel"
)

// texts are tried where a shape has a pattern or a length.
var texts = []string{"example", "arn:aws:example:us-east-1:123456789012:example/a", "123456789012", "example.com", "0000", "00000000-0000-0000-0000-000000000000", "sha256:" + strings.Repeat("0", 64), "https://example.com/a", "1"}

// makeUp gives a value for what a member holds. left gets the places without one, and above has the shapes around it.
func (c *Codec) makeUp(ref awsmodel.Ref, at string, above []string, left *[]string) (v any, ok bool) {
	s := c.model.Shape(ref.Target)
	inside := func(ref awsmodel.Ref, name string) (any, bool) {
		if slices.Contains(above, ref.Target) { // a shape inside of itself
			*left = append(*left, at+"/"+name)
			return nil, false
		}
		return c.makeUp(ref, at+"/"+name, append(slices.Clone(above), ref.Target), left)
	}
	traits := maps.Clone(s.Traits)
	if traits == nil {
		traits = object{}
	}
	maps.Copy(traits, ref.Traits)
	schema := c.schemaOf(s, traits)
	if values, _ := schema["enum"].([]any); len(values) > 0 {
		return values[0], true
	}
	switch s.Type {
	case "structure", "union":
		out := object{}
		for _, name := range slices.Sorted(maps.Keys(s.Members)) {
			if v, ok := inside(s.Members[name], name); ok {
				if out[name] = v; s.Type == "union" {
					break
				}
			}
		}
		return out, true
	case "list", "set":
		if v, ok := inside(s.Member, "*"); ok {
			return []any{v}, true
		}
		return []any{}, true
	case "map":
		if v, ok := inside(s.Value, "*"); ok {
			return object{"example": v}, true
		}
		return object{}, true
	case "timestamp":
		return "2026-01-10T08:00:00Z", true
	case "blob":
		return "ZXhhbXBsZQ==", true
	case "boolean":
		return true, true
	case "float", "double", "bigDecimal":
		return 1.5, true
	case "string":
		least, most := number(schema["minLength"], 0), number(schema["maxLength"], 1<<30)
		pattern, _ := schema["pattern"].(string)
		if text, ok := fitting(pattern, least, most); ok {
			return text, true
		}
	case "document":
	default:
		return number(schema["minimum"], 1), true
	}
	*left = append(*left, at)
	return nil, false
}

func number(v any, other int64) int64 {
	if n, ok := v.(json.Number); ok {
		if whole, err := n.Int64(); err == nil {
			return whole
		}
	}
	return other
}

// fitting looks for a text that has a pattern and a length.
func fitting(pattern string, least, most int64) (string, bool) {
	fits, err := regexp.Compile(pattern)
	if err != nil {
		return "", false
	}
	tries := slices.Clone(texts)
	if tree, err := syntax.Parse(pattern, syntax.Perl); err == nil {
		for more := range 64 { // what can be there more than once is there so often
			tries = append(tries, written(tree, more))
		}
	}
	for _, text := range tries {
		if n := int64(utf8.RuneCountInString(text)); n >= least && n <= most && fits.MatchString(text) {
			return text, true
		}
	}
	return "", false
}

// written writes a text for a part of a pattern.
func written(part *syntax.Regexp, more int) string {
	times := func(least, most int) string {
		n := max(least, more)
		if most >= 0 {
			n = min(n, most)
		}
		return strings.Repeat(written(part.Sub[0], 1), n)
	}
	switch part.Op {
	case syntax.OpLiteral:
		return string(part.Rune)
	case syntax.OpCharClass:
		for _, r := range "a0A-" {
			for i := 0; i < len(part.Rune); i += 2 {
				if part.Rune[i] <= r && r <= part.Rune[i+1] {
					return string(r)
				}
			}
		}
		if len(part.Rune) > 0 {
			return string(part.Rune[0])
		}
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return "a"
	case syntax.OpStar:
		return times(0, -1)
	case syntax.OpPlus:
		return times(1, -1)
	case syntax.OpQuest:
		return "" // it can be left out
	case syntax.OpRepeat:
		return times(part.Min, part.Max)
	case syntax.OpCapture, syntax.OpAlternate:
		return written(part.Sub[0], more)
	case syntax.OpConcat:
		var out strings.Builder
		for _, sub := range part.Sub {
			out.WriteString(written(sub, more))
		}
		return out.String()
	}
	return ""
}
