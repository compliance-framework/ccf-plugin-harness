package specs

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestNotABranch(t *testing.T) {
	const api = "https://api.github.com/repos/example/api/git/ref/"
	d := &Downloader{Transport: web{api + "heads/main": "{}", api + "heads/v1": "{}", api + "tags/v1": "{}", api + "tags/v2.0": "{}", api + "heads/feature": ""}}
	for address, want := range map[string]string{ // the start of the reason; empty: it passes
		raw(oldCommit):                  "",
		raw("refs/tags/v9"):             "",
		raw("v2.0"):                     "",
		raw("main"):                     "main is a branch",
		raw("v1"):                       "v1 is a branch", // and a tag
		raw("1111111"):                  "1111111 is no tag",
		raw("HEAD"):                     "HEAD is the newest commit",
		raw("refs/heads/main"):          "names a branch",
		"https://" + rawHost + "/a/b/c": "names no file of a commit",
		"https://github.com/example/api/raw/" + oldCommit + "/spec.json":                            "",
		"https://github.com/example/api/raw/main/spec.json":                                         "main is a branch",
		"https://github.com/example/api/blob/refs/heads/x/spec.json":                                "names a branch",
		"https://github.com/example/api/raw/refs/tags/x/spec.json":                                  "",
		"https://github.com/example/api/releases/download/v1/spec.json":                             "",
		"https://api.github.com/repos/example/api/contents/spec.json":                               "has no ref",
		"https://api.github.com/repos/example/api/contents/spec.json?ref=main":                      "main is a branch",
		"https://api.github.com/repos/example/api/contents/spec.json?ref=v2.0":                      "",
		"https://gitlab.com/g/s/p/-/raw/" + oldCommit + "/spec.json":                                "",
		"https://git.example.com/g/p/-/raw/main/spec.json":                                          "main is no commit",
		"https://gitlab.com/g/p/-/blob/v1/spec.json":                                                "v1 is no commit",
		"https://bitbucket.org/o/r/raw/master/spec.json":                                            "master is no commit",
		"https://bitbucket.org/o/r/src/" + oldCommit + "/spec.json":                                 "",
		"https://RAW.githubusercontent.com:443/example/api/main/spec.json":                          "main is a branch",
		"https://www.github.com/example/api/raw/main/spec.json":                                     "main is a branch",
		"https://github.com./example/api/releases/latest/download/spec.json":                        "names the latest release",
		"https://gitlab.com/api/v4/projects/1/repository/files/s.json/raw?ref=main":                 "main is no commit",
		"https://gitlab.com/api/v4/projects/1/repository/files/s.json/raw":                          "has no ref",
		"https://gitlab.com/api/v4/projects/g%2Fp/repository/files/a%2Fs.json/raw?ref=" + oldCommit: "",
		"https://gist.githubusercontent.com/u/1/raw/s.json":                                         "s.json is no commit",
		"https://gist.githubusercontent.com/u/1/raw/" + oldCommit + "/s.json":                       "",
		"https://example.com/main/spec.json":                                                        "",
	} {
		err := d.notABranch(context.Background(), address)
		if want == "" {
			if err != nil {
				t.Errorf("%s: %v", address, err)
			}
			continue
		}
		e, ok := errors.AsType[*BranchError](err)
		if !ok || !strings.HasPrefix(e.Why, want) || !strings.HasSuffix(err.Error(), "use the address of a commit or of a tag") {
			t.Errorf("%s: got %v, want %q", address, err, want)
		}
	}
}

func raw(ref string) string {
	return "https://raw.githubusercontent.com/example/api/" + ref + "/spec.json"
}
