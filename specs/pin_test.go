package specs

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const newCommit = "2222222222222222222222222222222222222222"

var mit = textOf("MIT")

// licence is the address of a licence at the root of the repo.
func licence(ref, name string) string {
	return "https://raw.githubusercontent.com/example/api/" + ref + "/" + name
}

// emulator makes an emulator's folder with a scope of these operations, and a tool that works on it.
func emulator(t *testing.T, w web, ids ...string) (*Tool, *contract.Scope, *[]string) {
	t.Helper()
	for _, ref := range []string{oldCommit, newCommit} {
		if name := licence(ref, "LICENSE"); w[raw(ref)] != "" && w[name] == "" {
			w[name] = mit
		}
	}
	dir := t.TempDir()
	write(t, dir, "harness.yaml", `{apiVersion: harness.ccf.dev/v1alpha1, kind: HarnessConfig,
 routes: [{spec: rest, hosts: [api.example.com], prefix: /}],
 errorEnvelope: {schema: "#/components/schemas/error", template: {message: "{{.Message}}"}},
 requiredResponseHeaders: [], undeclaredParams: []}`)
	notes := new([]string)
	return &Tool{Dir: dir, Download: &Downloader{Transport: w}, Note: func(s string) { *notes = append(*notes, s) }}, scope(t, dir, ids...), notes
}

func scope(t *testing.T, dir string, ids ...string) *contract.Scope {
	t.Helper()
	s := &contract.Scope{APIVersion: "harness.ccf.dev/v1alpha1", Kind: "EmulatorScope", Plugin: "plugin-example",
		Manifest: contract.ScopeSource{Commit: oldCommit, SHA256: contract.Sum(nil)}, Operations: []contract.ScopeOperation{}, Auth: []string{"pat"}, Faults: []string{}}
	for _, id := range ids {
		s.Operations = append(s.Operations, contract.ScopeOperation{ID: id, Spec: "rest", Use: contract.UseRead,
			Docs: "https://example.com", Pagination: contract.PaginationNone, Errors: []int{}})
	}
	data, err := contract.JSON(s)
	if err != nil {
		t.Fatal(err)
	}
	write(t, dir, "scope.json", string(data))
	return s
}

func write(t *testing.T, dir, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// contents reads every file of a folder.
func contents(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := fs.WalkDir(os.DirFS(dir), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		out[name] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func rest(commit, licence string) *Source {
	return &Source{Spec: "rest", URL: raw(commit), Version: "1", Licence: licence}
}

func TestPinAndMoveAPin(t *testing.T) {
	first := string(testdata(t, "example.json"))
	second := strings.Replace(strings.Replace(first, `"/status"`, `"/health"`, 1), `"inner": { "type": "integer" }`, `"inner": { "type": "string" }`, 1)
	tool, scope, _ := emulator(t, web{raw(oldCommit): first, raw(newCommit): second}, "orgs/get")
	ctx := context.Background()
	if err := tool.Pin(ctx, scope, rest(oldCommit, "MIT")); err != nil {
		t.Fatal(err)
	}
	before := contents(t, tool.Dir)
	if err := tool.Pin(ctx, scope, nil); err != nil {
		t.Fatal(err)
	}
	after := contents(t, tool.Dir)
	for name := range before {
		if before[name] != after[name] {
			t.Errorf("%s differs after the same pin", name)
		}
	}
	lock, err := contract.ParseLock("spec.lock", []byte(before["spec.lock"]))
	if err != nil {
		t.Fatal(err)
	}
	want := contract.SpecSource{URL: raw(oldCommit), Upstream: raw("HEAD"), Revision: oldCommit, SHA256: contract.Sum([]byte(first)), Bytes: int64(len(first))}
	if got := lock.Specs[0]; got.Source != want || !got.Vendored || got.Format != "openapi" || got.Version != "1" {
		t.Errorf("the lock has %+v", got)
	}
	if err := tool.Pin(ctx, scope, rest(newCommit, "MIT")); err != nil {
		t.Fatal(err)
	}
	after = contents(t, tool.Dir)
	if after["spec/rest.licence.txt"] != mit {
		t.Errorf("the licence's text is %q", after["spec/rest.licence.txt"])
	}
	for _, name := range []string{"spec.lock", "spec/rest.json", "spec/rest.index.json"} {
		if before[name] == after[name] {
			t.Errorf("%s is the same after another revision was pinned", name)
		}
	}
}

func TestLicences(t *testing.T) {
	example := string(testdata(t, "example.json"))
	page, ccby := "https://example.com/licence", textOf(contract.LicenceCCBY)
	for _, tc := range []struct {
		licence, page string
		text          string // the content of LICENSE at the root of the repo
		vendored      bool
		extra         []string // the files beside subset and index
		notes         int
	}{
		{"MIT", page, mit, true, []string{"spec/rest.licence.txt"}, 0},
		{"MIT", "", mit, true, []string{"spec/rest.licence.txt"}, 1},
		{"CC-BY-4.0", page, ccby, true, []string{"spec/rest.licence.txt", "spec/NOTICE"}, 0},
		{"MIT but not wanted", page, mit, false, []string{"spec/.gitignore"}, 1},
		{"proprietary", page, "", false, []string{"spec/.gitignore"}, 1},
		{"CC-BY-NC-4.0", page, ccby, false, []string{"spec/.gitignore"}, 1},
	} {
		tool, scope, notes := emulator(t, web{raw(oldCommit): example, page: "text", licence(oldCommit, "LICENSE"): tc.text}, "orgs/get")
		id, notWanted := strings.CutSuffix(tc.licence, " but not wanted")
		source := rest(oldCommit, id)
		source.LicenceSource, source.NotVendored = tc.page, notWanted
		if err := tool.Pin(context.Background(), scope, source); err != nil {
			t.Fatal(err)
		}
		got := contents(t, tool.Dir)
		lock, err := contract.ParseLock("spec.lock", []byte(got["spec.lock"]))
		if err != nil || lock.Specs[0].Vendored != tc.vendored || lock.Specs[0].Licence.Source != tc.page {
			t.Errorf("%s: %+v, %v", tc.licence, lock, err)
		}
		if len(*notes) != tc.notes {
			t.Errorf("%s: %d notes, want %d: %v", tc.licence, len(*notes), tc.notes, *notes)
		}
		for _, name := range []string{"spec/rest.licence.txt", "spec/NOTICE", "spec/.gitignore"} {
			if _, there := got[name]; there != slices.Contains(tc.extra, name) {
				t.Errorf("%s: %s is there: %v", tc.licence, name, there)
			}
		}
	}
	tool, scope, _ := emulator(t, web{raw(oldCommit): example}, "orgs/get")
	source := rest(oldCommit, "MIT")
	source.LicenceSource = page
	if err := tool.Pin(context.Background(), scope, source); err == nil || !strings.Contains(err.Error(), "the licence's page: "+page) {
		t.Errorf("a licence page that is not there gives %v", err)
	}
}

func TestLicenceText(t *testing.T) {
	const elsewhere = "https://example.com/spec.json"
	for name, tc := range map[string]struct {
		web  web
		url  string // of the specification
		text string // --licence-text
		from string // the address in the lock; empty: the pin fails
		want string // the error
	}{
		"at the root":           {web{}, raw(oldCommit), "", licence(oldCommit, "LICENSE"), ""},
		"under another name":    {web{licence(oldCommit, "LICENSE"): "-", licence(oldCommit, "LICENSE.md"): mit}, raw(oldCommit), "", licence(oldCommit, "LICENSE.md"), ""},
		"of another licence":    {web{licence(oldCommit, "LICENSE"): "Apache License"}, raw(oldCommit), "", "", "no text of the licence MIT was found"},
		"given":                 {web{"https://example.com/mit.txt": mit}, elsewhere, "https://example.com/mit.txt", "https://example.com/mit.txt", ""},
		"given, and a web page": {web{"https://example.com/mit": "<html>" + mit}, elsewhere, "https://example.com/mit", "", "does not hold the text of MIT"},
		"given, and not there":  {web{}, elsewhere, "https://example.com/none", "", "the licence's text: https://example.com/none: the server answered 404"},
		"given, of a branch":    {web{"https://git.example.com/g/p/-/raw/main/LICENSE": mit}, elsewhere, "https://git.example.com/g/p/-/raw/main/LICENSE", "", "main is no commit"},
		"nowhere to look":       {web{}, elsewhere, "", "", "give its address with --licence-text"},
	} {
		tc.web[tc.url] = string(testdata(t, "example.json"))
		tool, scope, _ := emulator(t, tc.web, "orgs/get")
		err := tool.Pin(context.Background(), scope, &Source{Spec: "rest", URL: tc.url, Version: "1", Licence: "MIT", LicenceText: tc.text})
		if tc.from == "" {
			if err == nil || !strings.Contains(err.Error(), tc.want) || len(contents(t, tool.Dir)) != 2 {
				t.Errorf("%s: got %v, want %q and no files", name, err, tc.want)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		lock, err := contract.ParseLock("spec.lock", []byte(contents(t, tool.Dir)["spec.lock"]))
		if err != nil || lock.Specs[0].Licence.Text.URL != tc.from {
			t.Errorf("%s: %+v, %v", name, lock, err)
		}
	}
}

func TestPinRefuses(t *testing.T) {
	example := string(testdata(t, "example.json"))
	tool, scope, _ := emulator(t, web{raw(oldCommit): example}, "orgs/get")
	before := contents(t, tool.Dir)
	other := rest(oldCommit, "MIT")
	other.Spec = "web"
	for want, source := range map[string]*Source{
		"the specification rest is not pinned yet":            nil,
		"the scope has no operation of the specification web": other,
		"the server answered 404":                             rest(newCommit, "MIT"),
		"licence.spdx: must be one line of text":              rest(oldCommit, "M\nIT"),
		"has the SHA-256 " + contract.Sum([]byte(example)) + ", and " + contract.Sum(nil) + " was asked for": {Spec: "rest", URL: raw(oldCommit), SHA256: contract.Sum(nil), Version: "1", Licence: "MIT"},
		"must not have a query": {Spec: "rest", URL: raw(oldCommit) + "?token=x", Version: "1", Licence: "MIT"},
	} {
		if err := tool.Pin(context.Background(), scope, source); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
	if after := contents(t, tool.Dir); len(after) != len(before) {
		t.Errorf("a pin that failed wrote files: %v", after)
	}
}

// With the hash that a plan has, only that file is pinned.
func TestPinWithAHash(t *testing.T) {
	example := string(testdata(t, "example.json"))
	tool, scope, _ := emulator(t, web{raw(oldCommit): example}, "orgs/get")
	source := rest(oldCommit, "MIT")
	source.SHA256 = strings.ToUpper(contract.Sum([]byte(example)))
	if err := tool.Pin(context.Background(), scope, source); err != nil {
		t.Error(err)
	}
}

func TestPinDropsWhatTheScopeNoLongerUses(t *testing.T) {
	tool, s, _ := emulator(t, web{raw(oldCommit): string(testdata(t, "example.json")), licence(oldCommit, "LICENSE"): textOf(contract.LicenceCCBY)}, "orgs/get")
	if err := tool.Pin(context.Background(), s, rest(oldCommit, "CC-BY-4.0")); err != nil {
		t.Fatal(err)
	}
	if err := tool.Pin(context.Background(), scope(t, tool.Dir), nil); err != nil {
		t.Fatal(err)
	}
	got := contents(t, tool.Dir)
	delete(got, "scope.json")
	delete(got, "harness.yaml")
	if len(got) != 1 || !strings.Contains(got["spec.lock"], "specs: []") {
		t.Errorf("left: %v", got)
	}
}

// A plan that takes its word back: the copy leaves the repo, because git goes on with a file that it knows.
func TestPinTakesACopyAway(t *testing.T) {
	tool, scope, notes := emulator(t, web{raw(oldCommit): string(testdata(t, "example.json"))}, "orgs/get")
	source := rest(oldCommit, "MIT")
	pin := func() map[string]string {
		t.Helper()
		if err := tool.Pin(context.Background(), scope, source); err != nil {
			t.Fatal(err)
		}
		return contents(t, tool.Dir)
	}
	if got := pin(); got["spec/rest.json"] == "" {
		t.Fatal("there is no copy to begin with")
	}
	source.NotVendored, *notes = true, nil
	got := pin()
	if got["spec/rest.json"] != "" || got["spec/rest.licence.txt"] != "" || got["spec/.gitignore"] != "/rest.json\n" || !strings.Contains(strings.Join(*notes, " "), "Run git rm --cached "+filepath.ToSlash(tool.Dir)+"/spec/rest.json before") {
		t.Errorf("the copy is still there, or nobody is told: %q", *notes)
	}
	if got := pin(); got["spec/rest.json"] == "" { // git ignores it now
		t.Error("the next pin does not build the subset")
	}
}

// The check of the vendor's errors is not left out without a word.
func TestPinWantsAWordOnErrors(t *testing.T) {
	tool, scope, _ := emulator(t, web{raw(oldCommit): string(testdata(t, "example.json"))}, "orgs/get")
	config := contents(t, tool.Dir)["harness.yaml"]
	i, j := strings.Index(config, " errorEnvelope:"), strings.Index(config, " requiredResponseHeaders:")
	write(t, tool.Dir, "harness.yaml", strings.Replace(config[:i]+config[j:], "routes: [{spec: rest, hosts: [api.example.com], prefix: /}]", "routes: []", 1))
	if err := tool.Pin(context.Background(), scope, rest(oldCommit, "MIT")); err == nil || !strings.Contains(err.Error(), "harness.yaml has no error envelope for rest") {
		t.Errorf("got %v", err)
	}
}

// What cannot be found out is not guessed, and nothing is written.
func TestPinWithoutAWordFromGitHub(t *testing.T) {
	tool, scope, _ := emulator(t, web{raw("v2.0"): string(testdata(t, "example.json"))}, "orgs/get")
	online := tool.Download.Transport
	for name, transport := range map[string]http.RoundTripper{
		"no answer": roundTripper(func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused") }),
		"no more calls": roundTripper(func(r *http.Request) (*http.Response, error) {
			resp, err := online.RoundTrip(r)
			if r.URL.Host == "api.github.com" {
				resp.StatusCode = http.StatusForbidden
			}
			return resp, err
		}),
	} {
		tool.Download.Transport = transport
		err := tool.Pin(context.Background(), scope, rest("v2.0", "MIT"))
		if _, ok := errors.AsType[*UnreachableError](err); !ok || !strings.Contains(err.Error(), "it cannot be told whether v2.0 is a branch") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	tool.Download.Transport = online // v2.0 is nothing there
	if err := tool.Pin(context.Background(), scope, rest("v2.0", "MIT")); err == nil || !strings.Contains(err.Error(), "v2.0 is no tag") {
		t.Errorf("got %v", err)
	}
	if got := contents(t, tool.Dir); len(got) != 2 {
		t.Errorf("there are %d files", len(got))
	}
}
