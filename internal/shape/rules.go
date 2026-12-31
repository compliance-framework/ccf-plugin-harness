package shape

import (
	"regexp"
	"time"
	"unicode/utf8"
)

// rule is a limit on a string, named by a field's tag.
type rule struct {
	pattern string
	not     string // a second pattern, which the string must not match
	max     int    // in characters; 0 is no limit
	what    string // how a problem names it
}

var rules = map[string]rule{
	"url":       {`^https://[^\s|<>@]+$`, "", 500, "an https URL"},
	"commit":    {`^[0-9a-f]{40}$`, "", 0, "a commit of 40 hex digits"},
	"pin":       {`^(v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?|[0-9a-f]{40})$`, "", 100, "a release such as v1.2.0, or a commit of 40 hex digits"},
	"sha256":    {`^[0-9a-f]{64}$`, "", 0, "a SHA-256 of 64 hex digits"},
	"plugin":    {`^plugin-[a-z0-9]+(-[a-z0-9]+)*$`, `-policies$`, 80, "a plugin's repo name"},
	"operation": {`^[A-Za-z0-9][A-Za-z0-9_./:{} -]*$`, "", 300, "an operation's id"},
	"field":     {`^[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*$`, "", 200, "a GraphQL field such as Type.field"},
	"header":    {`^[A-Za-z0-9-]+$`, "", 100, "a header's name"},
	"host":      {`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`, "", 253, "a host's name in lower case"},
	"path":      {`^/([A-Za-z0-9._~-]+(/[A-Za-z0-9._~-]+)*)?$`, "", 200, "a path such as /graphql, without a / at its end"},
	"line":      {`^[^\n\r|<>@]+$`, "", 400, "one line without | < > @"},
	"template":  {`^([^{}\n\r|<>@]|\{\{ \.[a-z][a-z0-9_]* \}\})+$`, "", 1000, "one line without | < > @, with {{ .label }} for a label"},
	"label":     {`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`, "", 63, "lower-case words joined by _"},
	"configkey": {`^[a-z][a-z0-9]*([_-][a-z0-9]+)*$`, "", 63, "lower-case words joined by _ or -"},
	"policies":  {`^plugin-[a-z0-9]+(-[a-z0-9]+)*-policies$`, "", 100, "a policy repo's name"},
	"repo":      {`^plugin-[a-z0-9]+(-[a-z0-9]+)*$`, "", 100, "a plugin's or a policy repo's name"},
	"module":    {`^[a-z0-9.-]+(/[A-Za-z0-9._~-]+)+$`, "", 0, "a Go module's path"},
	"env":       {`^[A-Z][A-Z0-9_]*$`, "", 0, "an environment variable's name"},
	"cwe":       {`^CWE-[1-9][0-9]{0,4}$`, "", 0, "a CWE id"},
	"package":   {`^compliance_framework(\.[a-z][a-z0-9_]*)+$`, "", 0, "a package below compliance_framework"},
	"input":     {`^[A-Za-z_][A-Za-z0-9_]*(\[\])?(\.[A-Za-z_][A-Za-z0-9_]*(\[\])?)*$`, "", 200, "a path in the input such as teams[].name"},
	"minted":    {`^emu_[A-Za-z0-9_]{16,}$`, "", 200, "a token that starts with emu_"},
	"scenario":  {`^[a-z0-9]+([_-][a-z0-9]+)*$`, "", 120, "lower-case words joined by _ or -"},
	"faultop":   {`^(\*|[A-Za-z0-9][A-Za-z0-9_./:{} -]*)$`, "", 300, "an operation's id, or *"},
	"duration":  {`^([0-9]+(\.[0-9]+)?(ms|s|m|h))+$`, "", 40, "a duration such as 2s"},
	"source":    {`^(https://[^\s|<>@]+|plugins/plugin-[a-z0-9-]+/(contract|docs)/[A-Za-z0-9._/-]+)$`, "", 500, "an https URL, or a file below plugins/<plugin>/contract or docs"},
	"pointer":   {`^(/[^/]+)+$`, "", 300, "a JSON pointer such as /meta/next"},
	"file":      {`^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$`, "", 500, "a path from the root of the repo, such as plugins/plugin-x/contract/api.yaml, without .. in it"},
	"text":      {`^[^\n\r]+$`, "", 1000, "one line of text"},
	"errorcode": {`^[A-Za-z0-9]([A-Za-z0-9_.:/ -]*[A-Za-z0-9])?$`, "", 120, "a vendor's code of an error, such as access_denied"},
	"status":    {`^[2-5][0-9][0-9]$`, "", 0, "a status such as 204"},
	"slug":      {`^[a-z0-9]+(-[a-z0-9]+)*$`, "", 63, "lower-case words joined by -"},
}

var compiled = func() map[string]*regexp.Regexp {
	out := map[string]*regexp.Regexp{}
	for _, r := range rules {
		out[r.pattern] = regexp.MustCompile(r.pattern)
		if r.not != "" {
			out[r.not] = regexp.MustCompile(r.not)
		}
	}
	return out
}()

func (r rule) accepts(s string) bool {
	if r == rules["duration"] { // the pattern takes one that is too long for Go
		if _, err := time.ParseDuration(s); err != nil {
			return false
		}
	}
	return compiled[r.pattern].MatchString(s) &&
		(r.not == "" || !compiled[r.not].MatchString(s)) &&
		(r.max == 0 || utf8.RuneCountInString(s) <= r.max)
}

// Accepts tells whether a string keeps the rule of this name.
func Accepts(name, s string) bool { return rules[name].accepts(s) }
