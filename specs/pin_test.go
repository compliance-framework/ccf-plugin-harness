package specs

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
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
	page, ccby := "https://example.com/licence", textOf("CC-BY-4.0")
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
		{"GPL-2.0-only", page, "", false, []string{"spec/.gitignore"}, 1},
		{"CC-BY-SA-4.0", page, textOf("CC-BY-SA-4.0"), true, []string{"spec/rest.licence.txt", "spec/NOTICE"}, 0},
		{"0BSD", page, textOf("0BSD"), true, []string{"spec/rest.licence.txt"}, 0},
		{"AGPL-3.0-only", page, textOf("AGPL-3.0-only"), true, []string{"spec/rest.licence.txt", "spec/NOTICE"}, 1},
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
		if notice, there := got["spec/NOTICE"]; there && notice != "spec/rest.json: A part of "+raw(oldCommit)+", version 1, under "+id+", whose text is in spec/rest.licence.txt. It was changed: only what the emulator needs was taken.\n" {
			t.Errorf("%s: the notice is %s", tc.licence, notice)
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

// OpenAPI 3.0 wants items in every list. One without them is no reason to refuse a vendor, and it is told.
func TestPinTellsOfListsOfAnything(t *testing.T) {
	example := string(testdata(t, "example.json"))
	with := func(items string) string {
		return strings.Replace(example, `"operationId": "orgs/get",`, `"operationId": "orgs/get", "parameters": [{ "name": "ids", "in": "query", "schema": { "type": "array"`+items+` } }],`, 1)
	}
	for text, want := range map[string]int{with(`, "items": { "type": "string" }`): 0, with(""): 1} {
		tool, scope, notes := emulator(t, web{raw(oldCommit): text, licence(oldCommit, "LICENSE"): mit}, "orgs/get")
		if err := tool.Pin(context.Background(), scope, rest(oldCommit, "MIT")); err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(strings.Join(*notes, "\n"), "Anything is taken there"); got != want {
			t.Errorf("%d notes, want %d: %q", got, want, *notes)
		}
		if err := tool.Verify(context.Background(), true); err != nil {
			t.Error(err)
		}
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
		"nowhere to look":       {web{}, elsewhere, "", "", "give its address, or its path, with --licence-text"},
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
	tool, s, _ := emulator(t, web{raw(oldCommit): string(testdata(t, "example.json")), licence(oldCommit, "LICENSE"): textOf("CC-BY-4.0")}, "orgs/get")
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

// A specification can be a file of the repo that the plan is in: the vendor has none, or a wrong one.
func TestPinAFile(t *testing.T) {
	const spec, text = "plugins/plugin-example/contract/api.json", "plugins/plugin-example/docs/LICENSE.txt"
	root := t.TempDir()
	for name, data := range map[string]string{spec: string(testdata(t, "example.json")), text: mit, "outside.json": "{}"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, root, name, data)
	}
	if err := os.Symlink("api.json", filepath.Join(root, "plugins/plugin-example/contract/link.json")); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tool, scope, notes := emulator(t, web{}, "orgs/get")
	tool.Download.Root = root
	source := &Source{Spec: "rest", URL: spec, Version: "1", Licence: "MIT", LicenceText: text}
	if err := tool.Pin(ctx, scope, source); err != nil {
		t.Fatal(err)
	}
	files := contents(t, tool.Dir)
	lock, err := contract.ParseLock("spec.lock", []byte(files["spec.lock"]))
	if err != nil {
		t.Fatal(err)
	}
	if got := lock.Specs[0]; got.Source.File != spec || got.Source.URL+got.Source.Upstream+got.Source.Revision != "" || got.Source.SHA256 != contract.Sum(testdata(t, "example.json")) || !got.Vendored || got.Licence.Text.File != text || got.Licence.Text.URL != "" {
		t.Errorf("got %+v", got)
	}
	if strings.Contains(files["spec.lock"], root) || files["spec/rest.licence.txt"] != mit {
		t.Errorf("got %s", files["spec.lock"])
	}
	for name, err := range map[string]error{"pin again": tool.Pin(ctx, scope, nil), "verify": tool.Verify(ctx, true), "fetch": tool.Fetch(ctx)} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// One under the AGPL, and a lock that does not say who made it: only a vendor has to be named.
	agpl := textOf("AGPL-3.0-only")
	write(t, root, text, agpl)
	if err := tool.Pin(ctx, scope, &Source{Spec: "rest", URL: spec, Version: "1", Licence: "AGPL-3.0-only", LicenceText: text}); err != nil {
		t.Fatal(err)
	}
	files = contents(t, tool.Dir)
	if lock, err := contract.ParseLock("spec.lock", []byte(files["spec.lock"])); err != nil || !lock.Specs[0].Vendored || files["spec/rest.licence.txt"] != agpl || files["spec/rest.json"] == "" {
		t.Errorf("under the AGPL: %v, %s", err, files["spec.lock"])
	}
	const address = "https://example.com/api.json"
	theirs := strings.Replace(files["spec.lock"], "file: "+spec, "url: "+address+"\n      upstream: "+address, 1)
	if _, err := contract.ParseLock("spec.lock", []byte(theirs)); err != nil {
		t.Errorf("a vendor's own under the AGPL: %v", err)
	}
	unnamed := regexp.MustCompile(`attribution: .*`)
	for lock, want := range map[string]string{files["spec.lock"]: "", theirs: "specs[0].licence.attribution: is needed for AGPL-3.0-only"} {
		if _, err := contract.ParseLock("spec.lock", []byte(unnamed.ReplaceAllString(lock, `attribution: ""`))); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("without a word of who made it: %v, want %q", err, want)
		}
	}
	write(t, root, text, mit)
	if err := tool.Pin(ctx, scope, source); err != nil {
		t.Fatal(err)
	}

	// Without the other repo nothing can be built again, and the subset says that it is not the one of the lock.
	tool.Download.Root = ""
	if err := tool.Verify(ctx, true); err == nil || !strings.Contains(err.Error(), "--source-root") {
		t.Errorf("without a root: %v", err)
	}
	tool.Download.Root = root
	write(t, root, spec, strings.Replace(string(testdata(t, "example.json")), "{", "{ ", 1))
	isMismatch(t, "a file that changed", tool.Verify(ctx, true), spec+": has the SHA-256")
	write(t, root, spec, string(testdata(t, "example.json")))

	*notes = nil
	source.NotVendored = true
	if err := tool.Pin(ctx, scope, source); err != nil || !strings.Contains(strings.Join(*notes, "\n"), spec+" is a file of the plan's repo. Whoever has only this one, such as its CI, cannot build the subset") {
		t.Errorf("not vendored: %v, %q", err, *notes)
	}
	for url, want := range map[string]string{
		"../outside.json": "is not a path inside the folder", "plugins/../outside.json": "is not a path inside the folder", filepath.Join(root, "outside.json"): "is not a path inside the folder",
		"plugins/plugin-example/contract/link.json": "is a symbolic link", "plugins/plugin-example/contract/none.json": "there is no such file below", "plugins/plugin-example/contract": "is not a regular file",
	} {
		source.URL = url
		if err := tool.Pin(ctx, scope, source); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", url, err, want)
		}
	}
}

// An address of no version can have another specification behind it tomorrow.
func TestPinWarnsOfAnAddressThatCanMove(t *testing.T) {
	const address, text = "https://vendor.example.com/api.json", "https://vendor.example.com/LICENSE"
	for name, tc := range map[string]struct {
		source Source
		want   string // empty: nothing is said
	}{
		"vendored":                      {Source{URL: address, Licence: "MIT", LicenceText: text}, "the subset is in the repo, so everything else goes on"},
		"not vendored":                  {Source{URL: address, Licence: "MIT", NotVendored: true}, "The licence MIT allows it to be in the repo: vendored: true in the plan prevents that"},
		"a licence that does not allow": {Source{URL: address, Licence: "proprietary"}, "spec fetch fails for whoever has not built the subset yet, such as a CI"},
		"a commit":                      {Source{URL: raw(oldCommit), Licence: "MIT"}, ""},
	} {
		example := string(testdata(t, "example.json"))
		tool, scope, notes := emulator(t, web{address: example, text: mit, raw(oldCommit): example}, "orgs/get")
		tc.source.Spec, tc.source.Version = "rest", "1"
		if err := tool.Pin(context.Background(), scope, &tc.source); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		said := strings.Join(*notes, "\n")
		if tc.want == "" && strings.Contains(said, "its content stays") || !strings.Contains(said, tc.want) {
			t.Errorf("%s: got %s", name, said)
		}
		if name == "a licence that does not allow" && strings.Contains(said, "prevents that") {
			t.Errorf("%s: it advises what the licence forbids: %s", name, said)
		}
	}
}

// The folder of an emulator can have files that somebody put there by hand.
func TestPinKeepsFilesOfOthers(t *testing.T) {
	texts := web{raw(oldCommit): string(testdata(t, "example.json")), licence(oldCommit, "LICENSE"): textOf("CC-BY-4.0")}
	for _, name := range []string{"spec/rest.json", "spec/rest.index.json", "spec/rest.licence.txt", "spec/NOTICE"} {
		tool, scope, _ := emulator(t, texts, "orgs/get")
		if err := os.MkdirAll(filepath.Join(tool.Dir, "spec"), 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, tool.Dir, name, "theirs")
		before := contents(t, tool.Dir)
		err := tool.Pin(context.Background(), scope, rest(oldCommit, "CC-BY-4.0"))
		if err == nil || !strings.Contains(err.Error(), filepath.FromSlash(name)+" is there already") || !strings.Contains(err.Error(), "move the file away") || !maps.Equal(before, contents(t, tool.Dir)) {
			t.Errorf("%s: got %v, or something was written", name, err)
		}
	}

	tool, scope, _ := emulator(t, web{raw(oldCommit): texts[raw(oldCommit)]}, "orgs/get")
	source := rest(oldCommit, "MIT")
	pin := func(source *Source) error { return tool.Pin(context.Background(), scope, source) }
	if err := pin(source); err != nil {
		t.Fatal(err)
	}
	write(t, tool.Dir, "spec/.gitignore", "theirs\n") // the lock wants none, so it stays
	write(t, tool.Dir, "spec/rest.json", "{}")        // the lock has this one, and a pin is there to build it again
	if err := pin(source); err != nil || contents(t, tool.Dir)["spec/.gitignore"] != "theirs\n" || contents(t, tool.Dir)["spec/rest.json"] == "{}" {
		t.Errorf("got %v, or .gitignore is gone", err)
	}
	source.NotVendored = true
	if err := pin(source); err == nil || !strings.Contains(err.Error(), ".gitignore is there already") {
		t.Errorf("a .gitignore of somebody else: %v", err)
	}
	if err := os.Remove(filepath.Join(tool.Dir, "spec", ".gitignore")); err != nil {
		t.Fatal(err)
	}
	if err := pin(source); err != nil {
		t.Fatal(err)
	}
	write(t, tool.Dir, "spec/.gitignore", "/rest.json\ntheirs\n")
	source.NotVendored = false
	if err := pin(source); err == nil || contents(t, tool.Dir)["spec/.gitignore"] != "/rest.json\ntheirs\n" {
		t.Errorf("a line that somebody added is gone, or git goes on to ignore the copy: %v", err)
	}
}
