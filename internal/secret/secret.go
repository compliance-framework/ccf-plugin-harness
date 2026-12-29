// Package secret knows the shapes of the credentials that well-known vendors give out. It is the one list
// of them: what a client may not send past an emulator, and what no report may hold, are the same.
package secret

import (
	"regexp"
	"strings"
)

// Redacted stands where a secret was.
const Redacted = "[redacted]"

// shapes begin with a prefix that a vendor chose so that its tokens can be found. A few characters after it
// are asked for, so that a text about such tokens is not one.
var shapes = []string{
	`gh[pousr]_[A-Za-z0-9_]{16,}`,  // GitHub: personal, OAuth, user, server and refresh tokens
	`github_pat_[A-Za-z0-9_]{16,}`, // GitHub: fine-grained tokens
	`glpat-[A-Za-z0-9_.-]{16,}`,    // GitLab
	`(?:AKIA|ASIA)[A-Z0-9]{16}`,    // AWS access keys
	`xox[a-z]-[A-Za-z0-9-]{10,}`,   // Slack
	`ATATT[A-Za-z0-9_=-]{16,}`,     // Atlassian
	`-----BEGIN [A-Z ]*PRIVATE KEY-----[^-]*(?:-----END [A-Z ]*PRIVATE KEY-----)?`,
}

var (
	anywhere = regexp.MustCompile(strings.Join(shapes, "|"))
	// A token begins where a word does. In the middle of one it is chance: text in base64url, such as the
	// signature of a JWT, has every shape some day. An escape of an address or of JSON ends a word too.
	word = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-]|%[0-9A-Fa-f]{2}|\\[nrtbf]|\\u[0-9A-Fa-f]{4})(?:` + strings.Join(shapes[:len(shapes)-1], "|") + `)|` + shapes[len(shapes)-1])
)

// Found tells whether a text has a credential of a known shape in it, as a word of its own or at the start of
// one.
func Found(text string) bool { return word.MatchString(text) }

// Anywhere tells the same of a text whose words cannot be told apart.
func Anywhere(text string) bool { return anywhere.MatchString(text) }

// Mask takes every credential of a known shape out of a text, wherever it stands: one that is taken out
// without need harms nobody.
func Mask(text string) string { return anywhere.ReplaceAllString(text, Redacted) }
