package specs

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// A new version of a service is another file, and the old one can stay beside it or go.
func TestLatestOfAnAWSModel(t *testing.T) {
	const (
		repo    = "https://api.github.com/repos/aws/api-models-aws/"
		commits = repo + "commits?per_page=1&path="
		pages   = "https://raw.githubusercontent.com/aws/api-models-aws/"
		sts     = "/models/sts/service/2011-06-15/sts-2011-06-15.json"
		other   = "/models/sts/service/2011-06-15/notes.json"
		sts2    = "/models/sts/service/2026-01-31/sts-2026-01-31.json"
		ecr     = "/models/ecr/service/2015-09-21/ecr-2015-09-21.json"
	)
	w := web{
		repo + "contents/models/sts/service": `[{"name": "2011-06-15", "type": "dir"}, {"name": "2026-01-31", "type": "dir"}, {"name": "2025-12-31", "type": "dir"},
			{"name": "2027-01-01", "type": "file"}, {"name": "next", "type": "dir"}]`,
		repo + "contents/models/ecr/service":                                  `[{"name": "2015-09-21", "type": "dir"}]`,
		repo + "contents/models/odd/service":                                  `[{"name": "next", "type": "dir"}]`,
		repo + "contents/models/broken/service":                               `{"message": "no"}`,
		commits + "models%2Fsts%2Fservice%2F2026-01-31%2Fsts-2026-01-31.json": `[{"sha": "` + newCommit + `"}]`,
		commits + "models%2Fecr%2Fservice%2F2015-09-21%2Fecr-2015-09-21.json": `[{"sha": "` + newCommit + `"}]`,
		commits + "models%2Fsts%2Fservice%2F2011-06-15%2Fnotes.json":          `[{"sha": "` + newCommit + `"}]`,
		pages + newCommit + other:                                             "beside a model",
		commits + "README.md":                                                 `[{"sha": "` + newCommit + `"}]`,
		"https://api.github.com/repos/example/fork/commits?per_page=1&path=models%2Fsts%2Fservice%2F2011-06-15%2Fsts-2011-06-15.json": `[{"sha": "` + newCommit + `"}]`,
		pages + newCommit + sts2:         "new version",
		pages + newCommit + ecr:          "one version",
		pages + newCommit + "/README.md": "no model",
		"https://raw.githubusercontent.com/example/fork/" + newCommit + sts: "of somebody else",
	}
	d := &Downloader{Transport: w}
	for address, want := range map[string]struct{ url, text string }{
		pages + oldCommit + sts:  {pages + newCommit + sts2, "new version"},
		pages + "HEAD" + sts:     {pages + newCommit + sts2, "new version"},
		pages + "HEAD" + sts2:    {pages + newCommit + sts2, "new version"},
		pages + oldCommit + ecr:  {pages + newCommit + ecr, "one version"},
		pages + "HEAD" + other:   {pages + newCommit + other, "beside a model"},
		pages + "HEAD/README.md": {pages + newCommit + "/README.md", "no model"},
		"https://raw.githubusercontent.com/example/fork/x" + sts: {"https://raw.githubusercontent.com/example/fork/" + newCommit + sts, "of somebody else"},
	} {
		got, err := d.Latest(context.Background(), address)
		if want := (Latest{URL: want.url, Revision: newCommit, SHA256: contract.Sum([]byte(want.text))}); err != nil || *got != want {
			t.Errorf("%s: got %+v, %v, want %+v", address, got, err, want)
		}
	}
	for name, want := range map[string]string{"odd": "has no folder with a version", "broken": "has no folder with a version", "gone": "404"} {
		_, err := d.Latest(context.Background(), pages+"HEAD/models/"+name+"/service/2015-09-21/"+name+"-2015-09-21.json")
		if _, ok := errors.AsType[*UnreachableError](err); !ok || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
