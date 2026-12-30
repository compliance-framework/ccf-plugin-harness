package files

import (
	"embed"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

//go:embed files.go
var embedded embed.FS

// folder has a file, and a link to a file, to a folder and to nothing. outside is what they point to.
func folder(t *testing.T) (dir, outside string) {
	t.Helper()
	dir, outside = t.TempDir(), t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(to, name string) {
		if err := os.Symlink(to, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "spec"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(outside, "secret"), "outside")
	write(filepath.Join(dir, "spec", "a.json"), "inside")
	link(filepath.Join(outside, "secret"), "file-link")
	link(outside, "folder-link")
	link("spec/a.json", "inner-link")
	link(filepath.Join(outside, "new"), "dangling-link")
	return dir, outside
}

func TestRead(t *testing.T) {
	dir, _ := folder(t)
	for name, want := range map[string]string{
		"spec/a.json":        "",
		"file-link":          "file-link: is a symbolic link",
		"inner-link":         "inner-link: is a symbolic link",
		"folder-link/secret": "folder-link: is a symbolic link",
		"spec":               "spec: is not a regular file",
		"../x":               "not a path inside the folder",
		"/etc/hosts":         "not a path inside the folder",
	} {
		got, err := Read(os.DirFS(dir), name)
		if want == "" && (err != nil || string(got) != "inside") || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %q, %v, want %q", name, got, err, want)
		}
	}
	if _, err := Read(os.DirFS(dir), "spec/none"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing file gives %v", err)
	}
	if got, err := Read(embedded, "files.go"); err != nil || len(got) == 0 {
		t.Errorf("an embedded file gives %v", err)
	}
}

func TestReadRefusesAFileThatIsTooLarge(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "large"))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(f.Truncate(MaxSize+1), f.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(os.DirFS(dir), "large"); err == nil || !strings.Contains(err.Error(), "is larger than 100 MiB") {
		t.Errorf("got %v", err)
	}
}

func TestWrite(t *testing.T) {
	dir, outside := folder(t)
	for _, name := range []string{"new", "spec/a.json", "deep/er/file"} {
		if err := Write(dir, name, []byte("written"), 0o640); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(dir, name))
		info, _ := os.Stat(filepath.Join(dir, name))
		if err != nil || string(got) != "written" || info.Mode().Perm() != 0o640 {
			t.Errorf("%s: %q, %v, %v", name, got, err, info.Mode())
		}
	}
	for _, name := range []string{"file-link", "folder-link/secret", "folder-link/new", "dangling-link", "inner-link", "../x", "spec"} {
		if err := Write(dir, name, []byte("written"), 0o644); err == nil {
			t.Errorf("%s was written", name)
		}
	}
	entries, err := os.ReadDir(outside)
	if err != nil || len(entries) != 1 {
		t.Errorf("outside has %v, %v", entries, err)
	}
	if got, _ := os.ReadFile(filepath.Join(outside, "secret")); string(got) != "outside" {
		t.Errorf("the file outside is %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*", ".*.tmp")); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestRemove(t *testing.T) {
	dir, outside := folder(t)
	for _, name := range []string{"spec/a.json", "spec/a.json", "none/none"} {
		if err := Remove(dir, name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "spec/a.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the file is still there: %v", err)
	}
	for _, name := range []string{"spec", "file-link", "folder-link/secret", "../x"} {
		if err := Remove(dir, name); err == nil {
			t.Errorf("%s was removed", name)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "secret")); err != nil {
		t.Error(err)
	}
}

func TestReplace(t *testing.T) {
	known := func(have []byte) bool { return strings.HasPrefix(string(have), "ours") }
	for name, tc := range map[string]struct {
		have     map[string]string
		own      []Own
		want, at string // of the error, and the file that it names
	}{
		"nothing there":          {nil, []Own{{Name: "a", Data: []byte("ours 1"), Known: known}, {Name: "b", Data: []byte("ours 2"), Known: known}}, "", ""},
		"ours":                   {map[string]string{"a": "ours 0"}, []Own{{Name: "a", Data: []byte("ours 1"), Known: known}, {Name: "b", Data: []byte("ours 2"), Known: known}}, "", ""},
		"empty":                  {map[string]string{"a": ""}, []Own{{Name: "a", Data: []byte("ours 1")}, {Name: "b", Data: []byte("ours 2")}}, "", ""},
		"the second is not ours": {map[string]string{"b": "theirs"}, []Own{{Name: "a", Data: []byte("ours 1"), Known: known}, {Name: "b", Data: []byte("ours 2"), Known: known}}, "does not replace it", "b"},
		"nothing knows it":       {map[string]string{"a": "ours 0"}, []Own{{Name: "a", Data: []byte("ours 1")}}, "does not replace it", "a"},
		"one name twice":         {nil, []Own{{Name: "a", Data: []byte("ours 1")}, {Name: "a", Data: []byte("ours 2")}}, "two files would have this name", ""},
	} {
		dir := t.TempDir()
		for file, text := range tc.have {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for i := range tc.own {
			tc.own[i].Perm = 0o600
		}
		err := Replace(dir, tc.own...)
		foreign, _ := errors.AsType[*ForeignError](err)
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) || tc.at != "" && (foreign == nil || foreign.File != filepath.Join(dir, tc.at)) {
			t.Errorf("%s: got %v", name, err)
		}
		for _, own := range tc.own {
			want := string(own.Data)
			if tc.want != "" {
				want = tc.have[own.Name]
			}
			if got, _ := os.ReadFile(filepath.Join(dir, own.Name)); string(got) != want {
				t.Errorf("%s: %s has %q, want %q", name, own.Name, got, want)
			}
		}
	}
	dir, outside := folder(t)
	if err := Replace(dir, Own{Name: "file-link", Data: []byte("x"), Perm: 0o600, Known: func([]byte) bool { return true }}); err == nil || !strings.Contains(err.Error(), "is a symbolic link") {
		t.Errorf("a link: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(outside, "secret")); string(got) != "outside" {
		t.Errorf("the file behind the link has %q", got)
	}
}

func TestPEM(t *testing.T) {
	const block = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	own := PEM("a.pem", []byte(block), 0o600)
	if !own.Known(own.Data) || own.Known([]byte(block)) || own.Known([]byte(block+Mark)) {
		t.Errorf("the mark is not known, or something else is: %q", own.Data)
	}
	if got, rest := pem.Decode(own.Data); got == nil || len(rest) > 0 {
		t.Errorf("it cannot be read: %q", own.Data)
	}
}
