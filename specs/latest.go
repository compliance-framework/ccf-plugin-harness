package specs

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Latest is the newest version behind an address.
type Latest struct {
	URL      string `json:"url"`      // one whose content does not change, when the host has such addresses
	Revision string `json:"revision"` // the commit in it; empty for a host without them
	SHA256   string `json:"sha256"`
}

// Latest follows an address to the newest version. For a file on GitHub that is the newest commit on
// the default branch that touched it, also when the address holds a commit already.
func (d *Downloader) Latest(ctx context.Context, address string) (*Latest, error) {
	out := &Latest{URL: address}
	if f, ok := parseGitHub(address); ok {
		path, err := url.PathUnescape(f.path)
		if err != nil {
			return nil, err
		}
		list := "https://api.github.com/repos/" + f.owner + "/" + f.repo + "/commits?per_page=1&path=" + url.QueryEscape(path)
		data, err := d.Get(ctx, list)
		if err != nil {
			return nil, err
		}
		var commits []struct{ SHA string }
		if err := json.Unmarshal(data, &commits); err != nil || len(commits) == 0 || !commit.MatchString(commits[0].SHA) {
			return nil, &UnreachableError{URL: list, Err: errors.New("no commit of the default branch has this file")}
		}
		out.Revision = commits[0].SHA
		out.URL = f.at(out.Revision)
	}
	data, err := d.Get(ctx, out.URL)
	if err != nil {
		return nil, err
	}
	out.SHA256 = contract.Sum(data)
	return out, nil
}

// Pinned downloads what a lock pins, and refuses anything else.
func (d *Downloader) Pinned(ctx context.Context, spec contract.LockedSpec) (Version, error) {
	data, err := d.Get(ctx, spec.Source.Address())
	if err != nil {
		return Version{}, err
	}
	if contract.Sum(data) != spec.Source.SHA256 {
		return Version{}, &UnreachableError{URL: spec.Source.Address(), Err: errors.New("the content is not what the lock pins")}
	}
	return Version{Name: spec.Version, Data: data}, nil
}

// At downloads a version by its address.
func (d *Downloader) At(ctx context.Context, address string) (Version, error) {
	data, err := d.Get(ctx, address)
	return Version{Name: revisionOf(address), Data: data}, err
}
