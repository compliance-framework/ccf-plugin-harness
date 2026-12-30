// Package secret knows the shapes of the credentials that well-known vendors give out. It is the one list
// of them: what a client may not send past an emulator, and what no report may hold, are the same.
package secret

import (
	"fmt"
	"regexp"
	"strings"
)

// Redacted stands where a secret was.
const Redacted = "[redacted]"

// shapes begin with a prefix that a vendor chose so that its tokens can be found. A few characters after it
// are asked for, so that a text about such tokens is not one.
var shapes = []string{
	// GitHub: personal, OAuth, user, server and refresh tokens. That of an installation is a number and a JWT since 2026
	`gh[pousr]_[A-Za-z0-9_]{16,}(?:[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+){2})?`,
	`github_pat_[A-Za-z0-9_]{16,}`, // GitHub: fine-grained tokens
	// GitLab: personal and the like, application, deploy, runner, job, trigger, feed, mail, agent, workspace, SCIM, feature flags, health check.
	// Some have a type or a number before what is drawn. That for mail, of a trigger and of an application have no capital letter
	`gl(?:pat|oas|dt|rtr?|cbt|jsrt|ptt|ft|imt|agent|wt|soat|ffct|hcat)-(?:[0-9a-z]{1,5}_)?(?:` + drawn(`_.-`) + `|[0-9a-z]{20,})[A-Za-z0-9_.-]*`,
	`(?:AKIA|ASIA)[A-Z0-9]{16}`,                                          // AWS access keys
	`AIza[A-Za-z0-9_-]{35}`,                                              // Google: API keys
	`ya29\.` + drawn(`_.-`) + `[A-Za-z0-9_.-]*`,                          // Google: access tokens
	`GOCSPX-` + drawn(`_-`) + `[A-Za-z0-9_-]*`,                           // Google: the secret of an OAuth client
	`[A-Za-z0-9_~.-]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}`,                    // Azure: the secret of an application
	`xoxd-(?:[A-Za-z0-9%+=]{24,}|` + drawn(`%+/=`) + `)[A-Za-z0-9%+/=]*`, // Slack: the cookie of a browser, which is base64, mostly escaped
	// Slack: bot, user, workspace, refresh, workflow. Most begin with the number of the workspace, and some have a version before it
	`(?:xox[a-z]|xwfp)-(?:(?:[0-9]-)?[0-9]{8,}-[A-Za-z0-9]|` + drawn(`-`) + `)[A-Za-z0-9-]*`,
	// Slack: app, and one that is renewed. Programs have names that begin so, and not so on
	`xapp-[0-9]-(?:[A-Z0-9]{6,}-[0-9]{6,}-[A-Za-z0-9]{16,}|` + drawn(``) + `[A-Za-z0-9]*)`,
	`AT[AC]TT3[A-Za-z0-9_=-]{16,}`, // Atlassian: API and access tokens. Without the 3 it is also a piece of DNA
	`ATBB[A-Za-z0-9]{28,}`,         // Atlassian: app passwords
	// One with a password has lines with a hyphen before the key
	`-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[^-]|-[^-])*(?:-----END [A-Z ]*PRIVATE KEY-----)?`,
}

// drawn is the shape of twenty characters that a vendor draws by chance: letters, digits and those of others. One of them is
// a capital letter, or else it is a name of words with hyphens, which can begin as a token does. One token in thirty thousand
// has none. What a vendor draws without capital letters needs a shape of its own.
func drawn(others string) string {
	shape := `[A-Z]`
	for rest := 1; rest < 20; rest++ {
		shape = fmt.Sprintf(`(?:[A-Z][A-Za-z0-9%[1]s]{%[2]d}|[a-z0-9%[1]s]%[3]s)`, others, rest, shape)
	}
	return shape
}

var (
	anywhere = regexp.MustCompile(strings.Join(shapes, "|"))
	// A token begins where a word does. In the middle of one it is chance: text in base64url, such as the
	// signature of a JWT, has every shape some day. An escape of an address or of JSON ends a word too.
	word, laterWord = beginning(`^|`), beginning(``)
)

func beginning(start string) *regexp.Regexp {
	return regexp.MustCompile(`(?:` + start + `[^A-Za-z0-9_-]|%[0-9A-Fa-f]{2}|\\[nrtbf]|\\u[0-9A-Fa-f]{4})(?:` + strings.Join(shapes[:len(shapes)-1], "|") + `)|` + shapes[len(shapes)-1])
}

// starts has, by its first byte, a piece that every credential of a shape has in it. Looking for these costs a hundredth of
// what the expressions do, and hardly any text has one.
var starts = func() (out [256][]string) {
	for _, s := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"glpat-", "gloas-", "gldt-", "glrt-", "glrtr-", "glcbt-", "gljsrt-", "glptt-", "glft-", "glimt-", "glagent-", "glwt-", "glsoat-", "glffct-", "glhcat-",
		"AKIA", "ASIA", "AIza", "ya29.", "GOCSPX-", "Q~", "xox", "xwfp-", "xapp-", "ATATT", "ATCTT3", "ATBB", "-----BEGIN "} {
		out[s[0]] = append(out[s[0]], s)
	}
	return out
}()

// What of a text around a piece decides whether it is a credential: at most 10 characters before it, an escape and the
// beginning of a shape, and behind it the shortest that a shape takes.
const (
	before = 12
	behind = 160
)

// near tells whether an expression fits somewhere in a text. It looks only where a piece of starts is. later is the same
// expression for a part that does not begin where the text does.
func near(text string, whole, later *regexp.Regexp) bool {
	for i := range len(text) {
		for _, s := range starts[text[i]] {
			if !strings.HasPrefix(text[i:], s) {
				continue
			}
			from, expression := max(0, i-before), later
			if from == 0 {
				expression = whole
			}
			if expression.MatchString(text[from:min(len(text), i+behind)]) {
				return true
			}
		}
	}
	return false
}

// Found tells whether a text has a credential of a known shape in it, as a word of its own or at the start of
// one.
func Found(text string) bool { return near(text, word, laterWord) }

// Anywhere tells the same of a text whose words cannot be told apart.
func Anywhere(text string) bool { return near(text, anywhere, anywhere) }

// Mask takes every credential of a known shape out of a text, wherever it stands: one that is taken out
// without need harms nobody.
func Mask(text string) string {
	if !Anywhere(text) {
		return text
	}
	return anywhere.ReplaceAllString(text, Redacted)
}
