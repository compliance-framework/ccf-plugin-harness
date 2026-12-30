package scaffold

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"text/template"
)

// encoders write a value into a file of a language. Plans and specifications come from other people, so no
// template may paste one in as it is; a test looks after that.
var encoders = template.FuncMap{
	"yaml":    inYAML,
	"go":      strconv.Quote,
	"mod":     inGoMod,
	"comment": inComment,
}

// inYAML gives a value as JSON has it, and so a text in double quotes. YAML reads that as the same.
func inYAML(v any) (string, error) {
	var out strings.Builder
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	return strings.TrimSuffix(out.String(), "\n"), err
}

var bare = regexp.MustCompile(`^[A-Za-z0-9._~/@+-]+$`)

// inGoMod gives a word of a go.mod, in quotes when it has to be.
func inGoMod(s string) string {
	if bare.MatchString(s) && !strings.Contains(s, "//") {
		return s
	}
	return strconv.Quote(s)
}

// inComment keeps a text on its line.
func inComment(s string) string {
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 }), " ")
}
