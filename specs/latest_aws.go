package specs

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// awsModel is where AWS keeps the model of a service: models/<service>/service/<version>/<service>-<version>.json,
// and the version is a date.
var (
	awsModel   = regexp.MustCompile(`^(models/([^/]+)/service)/([0-9]{4}-[0-9]{2}-[0-9]{2})/([^/]+)$`)
	awsVersion = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// newestVersion gives the file of the newest version of an AWS service. Any other file is the newest itself:
// it changes in its place.
func (d *Downloader) newestVersion(ctx context.Context, f githubFile) (githubFile, error) {
	m := awsModel.FindStringSubmatch(f.path)
	if !strings.EqualFold(f.owner+"/"+f.repo, "aws/api-models-aws") || m == nil || m[4] != m[2]+"-"+m[3]+".json" {
		return f, nil
	}
	list := "https://api.github.com/repos/" + f.owner + "/" + f.repo + "/contents/" + m[1]
	data, err := d.Get(ctx, list)
	if err != nil {
		return f, err
	}
	var versions []struct{ Name, Type string }
	newest := ""
	if err := json.Unmarshal(data, &versions); err == nil {
		for _, v := range versions {
			if v.Type == "dir" && awsVersion.MatchString(v.Name) {
				newest = max(newest, v.Name)
			}
		}
	}
	if newest == "" {
		return f, &UnreachableError{URL: list, Err: errors.New("the service has no folder with a version")}
	}
	f.path = m[1] + "/" + newest + "/" + m[2] + "-" + newest + ".json"
	return f, nil
}
