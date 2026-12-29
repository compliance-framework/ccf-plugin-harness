package specs

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// githubFile is a file on raw.githubusercontent.com. It is the one host whose addresses harness takes
// apart, because an address there can hold a commit.
type githubFile struct{ owner, repo, ref, path string }

const rawHost = "raw.githubusercontent.com"

var commit = regexp.MustCompile(`^[0-9a-f]{40}$`)

func parseGitHub(address string) (githubFile, bool) {
	u, err := url.Parse(address)
	if err != nil || contract.HostOf(u) != rawHost || u.RawQuery != "" {
		return githubFile{}, false
	}
	parts := strings.SplitN(strings.TrimPrefix(u.EscapedPath(), "/"), "/", 4)
	if len(parts) < 4 {
		return githubFile{}, false
	}
	f := githubFile{parts[0], parts[1], parts[2], parts[3]}
	if f.ref == "refs" { // refs/heads/<branch>/<path>, or refs/tags/
		rest := strings.SplitN(f.path, "/", 3)
		if len(rest) < 3 {
			return githubFile{}, false
		}
		f.ref, f.path = "refs/"+rest[0]+"/"+rest[1], rest[2]
	}
	return f, true
}

func (f githubFile) at(ref string) string {
	return "https://" + rawHost + "/" + f.owner + "/" + f.repo + "/" + ref + "/" + f.path
}

// revisionOf is the commit that an address holds, or empty.
func revisionOf(address string) string {
	if f, ok := parseGitHub(address); ok && commit.MatchString(f.ref) {
		return f.ref
	}
	return ""
}

// upstreamOf is the address that moves with the file: on GitHub, HEAD is the default branch.
func upstreamOf(address string) string {
	if f, ok := parseGitHub(address); ok {
		return f.at("HEAD")
	}
	return address
}
