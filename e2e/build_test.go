package e2e

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func unpacked(t *testing.T, file string) (names []string, texts map[string]string) {
	t.Helper()
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	texts = map[string]string{}
	for r := tar.NewReader(z); ; {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			return names, texts
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		names, texts[h.Name] = append(names, h.Name), string(data)
	}
}

func TestPack(t *testing.T) {
	const data = "{ \"ports\": [22] }\n"
	for name, c := range map[string]struct {
		files map[string]string
		link  string // from policies/, to b.rego
		want  []string
		data  []string
		left  []string
		fails string
	}{
		"without data files": {map[string]string{"b.rego": "b", "a/a.rego": "a", "a/a_test.rego": "t"}, "", []string{"policies/a/a.rego", "policies/a/a_test.rego", "policies/b.rego"}, nil, nil, ""},
		"with data files": {map[string]string{"b.rego": "b", "data.json": data, "a/data.yaml": "x: 1", "a/more.json": "{}", ".manifest": "{}", "README.md": "x"}, "",
			[]string{"policies/a/data.yaml", "policies/b.rego", "policies/data.json"}, []string{"policies/a/data.yaml", "policies/data.json"}, []string{"policies/a/more.json"}, ""},
		"with other files alone": {map[string]string{"b.rego": "b", "exceptions.json": "{}", "list.yml": "[]", ".regal.yaml": "x", "README.md": "x"}, "", []string{"policies/b.rego"}, nil, []string{"policies/exceptions.json", "policies/list.yml"}, ""},
		"tests alone":            {map[string]string{"b_test.rego": "b", "data.json": data}, "", nil, nil, nil, "has no policy"},
		"no folder":              {nil, "", nil, nil, nil, "has no folder policies/"},
		"a linked policy":        {map[string]string{"b.rego": "b"}, "c.rego", nil, nil, nil, "policies/c.rego is a link"},
		"linked data":            {map[string]string{"b.rego": "b"}, "data.json", nil, nil, nil, "policies/data.json is a link"},
		"a link otherwise":       {map[string]string{"b.rego": "b"}, "notes.md", []string{"policies/b.rego"}, nil, nil, ""},
	} {
		dir := t.TempDir()
		for file, text := range c.files {
			put(t, filepath.Join(dir, "repo", file), text)
		}
		if c.link != "" {
			if err := os.Symlink("b.rego", filepath.Join(dir, "repo", c.link)); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Mkdir(filepath.Join(dir, "to"), 0o755); err != nil {
			t.Fatal(err)
		}
		archive := filepath.Join(dir, "to", bundleFile)
		got, left, err := pack(filepath.Join(dir, "repo"), filepath.Join(dir, "to", "policies"), archive)
		if c.fails != "" {
			if e, ok := errors.AsType[*packError](err); !ok || !strings.Contains(e.Error(), c.fails) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(name, err)
		}
		names, texts := unpacked(t, archive)
		if !slices.Equal(names, c.want) || !slices.Equal(got, c.data) || !slices.Equal(left, c.left) {
			t.Errorf("%s: %v with the data %v, without %v", name, names, got, left)
		}
		for _, n := range names {
			if want := c.files[strings.TrimPrefix(n, "policies/")]; texts[n] != want {
				t.Errorf("%s: %s is %q", name, n, texts[n])
			}
		}
	}
}

// The image has the data files where an agent looks. The report says that a release can differ; most repos have none.
func TestDataFilesOfAPolicyRepo(t *testing.T) {
	t.Parallel()
	for _, has := range []bool{false, true} {
		dir := copied(t, "testdata/plugin-reference-policies")
		if has {
			put(t, filepath.Join(dir, "policies/data.json"), `{"max_owners": 3}`)
		}
		f := newFake(t, "")
		f.tool("gooci", `case "$1" in upload-single) cp "$2" `+filepath.Join(f.dir, "uploaded")+`;; esac`)
		r, _, err := do(t, f, func(o *Options) { o.Policies = []string{dir} })
		if err != nil || r.Result != "passed" {
			t.Fatal(r, err)
		}
		_, texts := unpacked(t, filepath.Join(f.dir, "uploaded"))
		if text, there := texts["policies/data.json"]; there != has || has && text != `{"max_owners": 3}` || texts["policies/code_owners/code_owners.rego"] == "" {
			t.Errorf("with data %v the image has %d files, and %q", has, len(texts), text)
		}
		if said := slices.ContainsFunc(r.Notes, func(n string) bool { return strings.HasPrefix(n, "plugin-reference-policies has data files") }); said != has {
			t.Errorf("with data %v: %q", has, r.Notes)
		}
	}
}

// A file that could pass for data and that nobody reads is told, and nothing is when there is none.
func TestFilesThatAreNotInTheImage(t *testing.T) {
	t.Parallel()
	for _, has := range []bool{false, true} {
		dir := copied(t, "testdata/plugin-reference-policies")
		if has {
			put(t, filepath.Join(dir, "policies/exceptions.json"), `{"example-org": true}`)
		}
		r, _, err := do(t, newFake(t, ""), func(o *Options) { o.Policies = []string{dir} })
		if err != nil || r.Result != "passed" {
			t.Fatal(r, err)
		}
		if said := slices.ContainsFunc(r.Notes, func(n string) bool {
			return strings.HasPrefix(n, "plugin-reference-policies has files in policies/ that are not in its image") && strings.HasSuffix(n, ": policies/exceptions.json")
		}); said != has {
			t.Errorf("with the file %v: %q", has, r.Notes)
		}
	}
}

// A release has no file that git ignores, and the commit in the report does not tell of one. So it is not built.
func TestOnlyWhatGitKnowsIsBuilt(t *testing.T) {
	t.Parallel()
	dir := copied(t, "testdata/plugin-reference-policies")
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "commit.gpgsign=false"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	build := func() (string, []string) {
		t.Helper()
		b := &builder{work: t.TempDir()}
		dst, err := b.copy(t.Context(), "x", dir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for name := range logs(t, dst) {
			names = append(names, name)
		}
		slices.Sort(names)
		return commitOf(t.Context(), dir), names
	}
	put(t, filepath.Join(dir, ".gitignore"), "local*.rego\n")
	commit, all := build()
	if commit != "unknown" || len(all) != 17 {
		t.Errorf("without git: %s, %d files %v", commit, len(all), all)
	}
	run("init", "-q")
	run("add", ".")
	run("commit", "-qm", "x")
	put(t, filepath.Join(dir, "policies/local.rego"), "package x\n")
	put(t, filepath.Join(dir, "dist/old"), "x")
	commit, files := build()
	if len(commit) != 40 && commit[40:] != " with changes" || !slices.Equal(files, all) {
		t.Errorf("%s, %v", commit, files)
	}
	put(t, filepath.Join(dir, "policies/new.rego"), "package x\n")
	run("config", "status.showUntrackedFiles", "no") // which is how a person can have git
	if commit, files = build(); !strings.HasSuffix(commit, " with changes") || !slices.Contains(files, "policies/new.rego") {
		t.Errorf("a policy that git does not track: %s, %v", commit, files)
	}
	if err := os.Remove(filepath.Join(dir, "policies/code_owners/code_owners_test.rego")); err != nil {
		t.Fatal(err)
	}
	commit, files = build()
	if !strings.HasSuffix(commit, " with changes") || !slices.Contains(files, "policies/new.rego") || slices.Contains(files, "policies/code_owners/code_owners_test.rego") {
		t.Errorf("%s, %v", commit, files)
	}
}
