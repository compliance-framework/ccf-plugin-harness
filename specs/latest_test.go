package specs

import (
	"context"
	"errors"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func TestLatest(t *testing.T) {
	const list = "https://api.github.com/repos/example/api/commits?per_page=1&path="
	d := &Downloader{Transport: web{
		list + "spec.json":            `[{"sha": "` + newCommit + `", "commit": {}}]`,
		raw(newCommit):                "newest",
		"https://example.com/openapi": "elsewhere",
		list + "gone.json":            `[]`,
		list + "odd.json":             `{"message": "no"}`,
	}}
	onGitHub := Latest{URL: raw(newCommit), Revision: newCommit, SHA256: contract.Sum([]byte("newest"))}
	for address, want := range map[string]Latest{
		raw("main"):                   onGitHub,
		raw(oldCommit):                onGitHub,
		raw("refs/heads/main"):        onGitHub,
		"https://example.com/openapi": {URL: "https://example.com/openapi", SHA256: contract.Sum([]byte("elsewhere"))},
	} {
		got, err := d.Latest(context.Background(), address)
		if err != nil || *got != want {
			t.Errorf("%s: got %+v, %v, want %+v", address, got, err, want)
		}
	}
	for _, name := range []string{"gone.json", "odd.json", "unknown.json"} {
		_, err := d.Latest(context.Background(), "https://raw.githubusercontent.com/example/api/main/"+name)
		if _, ok := errors.AsType[*UnreachableError](err); !ok {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestPinnedRefusesOtherContent(t *testing.T) {
	d := &Downloader{Transport: web{raw(oldCommit): "content"}}
	spec := contract.LockedSpec{Version: "1", Source: contract.SpecSource{URL: raw(oldCommit), SHA256: contract.Sum([]byte("content"))}}
	if got, err := d.Pinned(context.Background(), spec); err != nil || got.Name != "1" || string(got.Data) != "content" {
		t.Errorf("got %+v, %v", got, err)
	}
	spec.Source.SHA256 = contract.Sum([]byte("other"))
	if _, err := d.Pinned(context.Background(), spec); err == nil {
		t.Error("other content is accepted")
	}
}
