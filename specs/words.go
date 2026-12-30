package specs

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// afterAuthorization is the word that a text has after the name of the header, as in "Authorization: Token abc".
var afterAuthorization = regexp.MustCompile("(?i)\\bauthorization[`\"']*\\s*:\\s*[`\"']*([A-Za-z][A-Za-z0-9_-]*)[ =]")

// tokenWord finds what stands before a token in Authorization when that is another word than Bearer: the scheme of
// HTTP, or what a description has in an example.
func (d *openAPI) tokenWord(ops []contract.ScopeOperation) (word, says string, err error) {
	subset, err := d.subset(ops, "")
	if err != nil {
		return "", "", err
	}
	schemes := object(object(subset["components"])["securitySchemes"])
	for _, id := range slices.Sorted(maps.Keys(schemes)) {
		scheme := object(schemes[id])
		text, _ := scheme["description"].(string)
		var found string
		if kind, _ := scheme["type"].(string); strings.EqualFold(kind, "http") {
			found, _ = scheme["scheme"].(string)
		}
		if m := afterAuthorization.FindStringSubmatch(text); m != nil && (found == "" || strings.EqualFold(found, "bearer")) {
			found = m[1]
		}
		if found != "" && !slices.Contains([]string{"bearer", "basic", "digest"}, strings.ToLower(found)) {
			return short(found), short(text), nil
		}
	}
	return "", "", nil
}
