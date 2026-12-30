package specs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// BranchError is an address whose content moves. A lock with one would stop to fit its hash some day.
type BranchError struct{ Address, Why string }

func (e *BranchError) Error() string {
	return fmt.Sprintf("%s: %s; use the address of a commit or of a tag", contract.ShowAddress(e.Address), e.Why)
}

// source files behind a page or an address of a code host: the ref is the first submatch, and with it begins
// the rest of the path.
var refIn = map[string]*regexp.Regexp{
	"github.com":                 regexp.MustCompile(`^/([^/]+/[^/]+)/(?:raw|blob)/(.+)$`),
	"bitbucket.org":              regexp.MustCompile(`^/([^/]+/[^/]+)/(?:raw|src)/(.+)$`),
	"gist.githubusercontent.com": regexp.MustCompile(`^/([^/]+/[^/]+)/raw/(.+)$`),
	"":                           regexp.MustCompile(`^/(.+?)/-/(?:raw|blob)/(.+)$`), // GitLab, on whatever host
}

// The APIs that give a file have its ref in the query, or none for the default branch.
var (
	gitHubFile   = regexp.MustCompile(`^/repos/([^/]+/[^/]+)/contents/`)
	gitLabFile   = regexp.MustCompile(`^/api/v4/projects/(.+)/repository/files/.+/raw$`)
	gitHubLatest = regexp.MustCompile(`^/[^/]+/[^/]+/releases/latest/`)
)

// notABranch refuses an address that can be told to name a branch, and one of a code host where that cannot
// be told. On GitHub a name is looked up. Other hosts have to have a commit in the address. An address of
// any other kind says nothing, and passes.
func (d *Downloader) notABranch(ctx context.Context, address string) error {
	u, err := url.Parse(address)
	if err != nil || contract.IsFile(address) || contract.CheckAddress(address) != nil {
		return nil //nolint:nilerr // the download says what is wrong
	}
	refuse := func(format string, args ...any) error { return &BranchError{address, fmt.Sprintf(format, args...)} }
	var repo, rest string
	host := contract.HostOf(u)
	github := host != "gist.githubusercontent.com" // where nothing can be looked up
	switch f, isRaw := parseGitHub(address); {
	case isRaw:
		repo, rest = f.owner+"/"+f.repo, f.ref
	case host == rawHost:
		return refuse("names no file of a commit")
	case host == "github.com" && gitHubLatest.MatchString(u.Path):
		return refuse("names the latest release")
	case host == "api.github.com" && gitHubFile.MatchString(u.Path), gitLabFile.MatchString(u.Path):
		m := gitHubFile.FindStringSubmatch(u.Path)
		if github = host == "api.github.com"; !github {
			m = gitLabFile.FindStringSubmatch(u.Path)
		}
		if repo, rest = m[1], u.Query().Get("ref"); rest == "" {
			return refuse("has no ref, so it is the default branch's file")
		}
	default:
		if refIn[host] == nil {
			host = ""
		}
		m := refIn[host].FindStringSubmatch(u.Path)
		if m == nil {
			return nil
		}
		repo, rest, github = m[1], m[2], host == "github.com"
	}
	rest = strings.TrimPrefix(rest, "refs/")
	kind, name, _ := strings.Cut(rest, "/")
	switch {
	case commit.MatchString(kind):
		return nil
	case kind == "HEAD":
		return refuse("HEAD is the newest commit of the default branch")
	case kind == "heads":
		return refuse("names a branch")
	case kind == "tags" && name != "":
		return nil
	case !github:
		return refuse("%s is no commit, and it cannot be told whether it is a branch", kind)
	}
	return d.isTag(ctx, address, repo, kind)
}

// isTag asks GitHub what a name is. One that is a branch and a tag is refused, because it is not known which
// of them the address gives.
func (d *Downloader) isTag(ctx context.Context, address, repo, name string) error {
	has := func(kind string) (bool, error) {
		_, err := d.Get(ctx, "https://api.github.com/repos/"+repo+"/git/ref/"+kind+"/"+url.PathEscape(name))
		if e, ok := errors.AsType[*UnreachableError](err); ok && e.Status == http.StatusNotFound {
			return false, nil
		}
		return err == nil, err
	}
	branch, err := has("heads")
	if err == nil && branch {
		return &BranchError{address, name + " is a branch"}
	}
	tag := false
	if err == nil {
		tag, err = has("tags")
	}
	if err != nil {
		return fmt.Errorf("%s: it cannot be told whether %s is a branch: %w", contract.ShowAddress(address), name, err)
	}
	if !tag {
		return &BranchError{address, name + " is no tag"}
	}
	return nil
}
