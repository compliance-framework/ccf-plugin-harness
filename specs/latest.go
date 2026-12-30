package specs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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
// the default branch that touched it, also when the address holds a commit already. AWS puts a new version of
// a service's API into another file, and then that file is the newest. A .proto file has others with it, so
// there it is the newest commit of all, and the given address when nothing changed since.
func (d *Downloader) Latest(ctx context.Context, address string) (*Latest, error) {
	if err := contract.CheckSource(address); err != nil { // a file on GitHub gets another address, without what is wrong with this one
		return nil, fmt.Errorf("%s: %w", contract.ShowAddress(address), err)
	}
	out := &Latest{URL: address}
	if f, ok := parseGitHub(address); ok {
		if isProto(address) {
			return d.latestBundle(ctx, address, f)
		}
		f, err := d.newestVersion(ctx, f)
		if err != nil {
			return nil, err
		}
		path, err := url.PathUnescape(f.path)
		if err != nil {
			return nil, err
		}
		list := "https://api.github.com/repos/" + f.owner + "/" + f.repo + "/commits?per_page=1&path=" + url.QueryEscape(path)
		if out.Revision, err = d.newestCommit(ctx, list); err != nil {
			return nil, err
		}
		out.URL = f.at(out.Revision)
	}
	data, err := d.whole(ctx, out.URL)
	if err != nil {
		return nil, err
	}
	out.SHA256 = contract.Sum(data)
	return out, nil
}

func (d *Downloader) newestCommit(ctx context.Context, list string) (string, error) {
	data, err := d.Get(ctx, list)
	if err != nil {
		return "", err
	}
	var commits []struct{ SHA string }
	if err := json.Unmarshal(data, &commits); err != nil || len(commits) == 0 || !commit.MatchString(commits[0].SHA) {
		return "", &UnreachableError{URL: list, Err: errors.New("no commit of the default branch has this file")}
	}
	return commits[0].SHA, nil
}

// latestBundle compares a .proto file and its imports at the head of the default branch with those at the given address.
func (d *Downloader) latestBundle(ctx context.Context, address string, f githubFile) (*Latest, error) {
	head, err := d.newestCommit(ctx, "https://api.github.com/repos/"+f.owner+"/"+f.repo+"/commits?per_page=1")
	if err != nil {
		return nil, err
	}
	data, err := d.bundle(ctx, f.at(head))
	if err != nil {
		return nil, err
	}
	out := &Latest{URL: f.at(head), Revision: head, SHA256: contract.Sum(data)}
	if given := revisionOf(address); given != "" && given != head {
		old, err := d.bundle(ctx, address)
		if gone, ok := errors.AsType[*UnreachableError](err); err != nil && (!ok || gone.Status != http.StatusNotFound) {
			return nil, err
		}
		if err == nil && contract.Sum(old) == out.SHA256 {
			out.URL, out.Revision = address, given
		}
	}
	return out, nil
}

// whole gets a specification: a file, or a .proto file with all that it imports.
func (d *Downloader) whole(ctx context.Context, address string) ([]byte, error) {
	if isProto(address) {
		return d.bundle(ctx, address)
	}
	return d.Get(ctx, address)
}

// Pinned downloads what a lock pins, and refuses anything else.
func (d *Downloader) Pinned(ctx context.Context, spec contract.LockedSpec) (Version, error) {
	data, err := d.whole(ctx, spec.Source.Address())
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
	data, err := d.whole(ctx, address)
	return Version{Name: revisionOf(address), Data: data}, err
}
