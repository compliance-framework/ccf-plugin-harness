package specs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func TestVerifyWhatWasPinned(t *testing.T) {
	tool, scope, _ := emulator(t, web{raw(oldCommit): string(testdata(t, "example.json"))}, "orgs/get", "repos/get-content")
	if err := tool.Pin(context.Background(), scope, rest(oldCommit, "MIT")); err != nil {
		t.Fatal(err)
	}
	for _, upstream := range []bool{false, true} {
		if err := tool.Verify(context.Background(), upstream); err != nil {
			t.Errorf("upstream %v: %v", upstream, err)
		}
	}
}

func TestVerifyFindsAChange(t *testing.T) {
	example := string(testdata(t, "example.json"))
	for name, tc := range map[string]struct {
		change   func(t *testing.T, dir string)
		upstream bool
		want     string
	}{
		"one byte of the subset": {func(t *testing.T, dir string) {
			write(t, dir, "spec/rest.json", strings.Replace(contents(t, dir)["spec/rest.json"], "login", "logon", 1))
		}, false, "spec/rest.json: has the SHA-256"},
		"the subset and its hash together": {func(t *testing.T, dir string) {
			all := contents(t, dir)
			doctored := strings.Replace(all["spec/rest.json"], `"login"`, `"logon"`, 1)
			write(t, dir, "spec/rest.json", doctored)
			write(t, dir, "spec.lock", strings.Replace(all["spec.lock"], contract.Sum([]byte(all["spec/rest.json"])), contract.Sum([]byte(doctored)), 1))
		}, true, "spec/rest.json: the pinned specification gives a file with the SHA-256"},
		"a pattern that is no longer checked": {func(t *testing.T, dir string) {
			write(t, dir, "spec.lock", strings.Replace(contents(t, dir)["spec.lock"], "uncheckedPatterns: []", "uncheckedPatterns: [/x/pattern]", 1))
		}, false, "uncheckedPatterns of rest are not those of its subset"},
		"the index and its hash together": {func(t *testing.T, dir string) {
			all := contents(t, dir)
			doctored := strings.Replace(all["spec/rest.index.json"], "GET /status", "GET /statuz", 1)
			write(t, dir, "spec/rest.index.json", doctored)
			write(t, dir, "spec.lock", strings.Replace(all["spec.lock"], contract.Sum([]byte(all["spec/rest.index.json"])), contract.Sum([]byte(doctored)), 1))
		}, true, "spec/rest.index.json: the pinned specification gives a file with the SHA-256"},
		"the licence's text": {func(t *testing.T, dir string) { write(t, dir, "spec/rest.licence.txt", mit+" or not") }, false, "spec/rest.licence.txt: has the SHA-256"},
		"the licence's text and its hash together": {func(t *testing.T, dir string) {
			write(t, dir, "spec/rest.licence.txt", "none")
			write(t, dir, "spec.lock", strings.Replace(contents(t, dir)["spec.lock"], contract.Sum([]byte(mit)), contract.Sum([]byte("none")), 1))
		}, true, "/LICENSE: has the SHA-256"},
		"one of two operations that left the scope": {func(t *testing.T, dir string) { scope(t, dir, "orgs/get") }, false,
			"has orgs/delete, which is not in the scope"},
		"an operation that was not pinned": {func(t *testing.T, dir string) { scope(t, dir, "orgs/get", "orgs/delete", "repos/get-content") }, false,
			"does not have repos/get-content, which is in the scope"},
		"an operation that left the scope": {func(t *testing.T, dir string) { scope(t, dir, "orgs/delete") }, false, "run harness spec pin"},
		"an operation that is in no specification": {func(t *testing.T, dir string) { scope(t, dir, "orgs/get", "orgs/sso") }, false,
			"orgs/sso is not in the specification rest"},
	} {
		t.Run(name, func(t *testing.T) {
			tool, scope, _ := emulator(t, web{raw(oldCommit): example}, "orgs/get", "orgs/delete")
			if err := tool.Pin(context.Background(), scope, rest(oldCommit, "MIT")); err != nil {
				t.Fatal(err)
			}
			tc.change(t, tool.Dir)
			err := tool.Verify(context.Background(), tc.upstream)
			if _, ok := errors.AsType[*MismatchError](err); !ok || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestVerifyFindsAChangeOfTheSource(t *testing.T) {
	w := web{raw(oldCommit): string(testdata(t, "example.json"))}
	tool, scope, _ := emulator(t, w, "orgs/get")
	if err := tool.Pin(context.Background(), scope, rest(oldCommit, "MIT")); err != nil {
		t.Fatal(err)
	}
	w[raw(oldCommit)] += " "
	for name, err := range map[string]error{"verify": tool.Verify(context.Background(), true), "pin": tool.Pin(context.Background(), scope, nil)} {
		if _, ok := errors.AsType[*MismatchError](err); !ok {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestFetch(t *testing.T) {
	w := web{raw(oldCommit): string(testdata(t, "example.json"))}
	tool, scope, _ := emulator(t, w, "orgs/get")
	ctx := context.Background()
	if err := tool.Pin(ctx, scope, rest(oldCommit, "proprietary")); err != nil {
		t.Fatal(err)
	}
	subset := contents(t, tool.Dir)["spec/rest.json"]
	remove := func() {
		if err := os.Remove(filepath.Join(tool.Dir, "spec/rest.json")); err != nil {
			t.Fatal(err)
		}
	}
	remove()
	if err := tool.Verify(ctx, false); err == nil || !strings.Contains(err.Error(), "harness spec fetch") {
		t.Errorf("a subset that was not fetched gives %v", err)
	}
	if err := tool.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	if contents(t, tool.Dir)["spec/rest.json"] != subset {
		t.Error("fetch gives another subset")
	}
	w[raw(oldCommit)] = strings.Replace(w[raw(oldCommit)], "login", "logon", 1)
	if err := tool.Fetch(ctx); err != nil {
		t.Errorf("a subset that is there is fetched again: %v", err)
	}
	remove()
	if err := tool.Fetch(ctx); err == nil || contents(t, tool.Dir)["spec/rest.json"] != "" {
		t.Errorf("another specification is accepted: %v", err)
	}
}
