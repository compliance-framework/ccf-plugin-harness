package parcel

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestThereAndBack(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	for name, mode := range map[string]os.FileMode{"creds/creds.json": 0o600, "creds/client/a.pem": 0o600, "run.yml": 0o644} {
		file := filepath.Join(from, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(name), mode); err != nil {
			t.Fatal(err)
		}
	}
	var b bytes.Buffer
	if err := Write(&b, Item{filepath.Join(from, "creds"), "creds"}, Item{filepath.Join(from, "run.yml"), "deep/config.yml"}); err != nil {
		t.Fatal(err)
	}
	parcel := b.Bytes()
	for range 2 { // the second time everything is there already
		if err := Open(bytes.NewReader(parcel), to); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{"creds/creds.json": "creds/creds.json", "creds/client/a.pem": "creds/client/a.pem", "deep/config.yml": "run.yml"} {
		data, err := os.ReadFile(filepath.Join(to, name))
		if err != nil || string(data) != want {
			t.Errorf("%s: %q, %v", name, data, err)
		}
	}
	if info, err := os.Stat(filepath.Join(to, "creds/creds.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the mode: %v, %v", info, err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(from, "creds", "link")); err != nil {
		t.Fatal(err)
	}
	if err := Write(&b, Item{filepath.Join(from, "creds"), "creds"}); err == nil {
		t.Error("a link is packed")
	}
}

func TestOpenStaysInItsFolder(t *testing.T) {
	outside := t.TempDir()
	for name, header := range map[string]*tar.Header{
		"a way up":        {Name: "../x", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1},
		"an absolute one": {Name: filepath.Join(outside, "x"), Typeflag: tar.TypeReg, Mode: 0o644, Size: 1},
		"a link":          {Name: "x", Typeflag: tar.TypeSymlink, Linkname: outside},
	} {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		if err := w.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Size > 0 {
			_, _ = w.Write([]byte("x"))
		}
		_ = w.Close()
		if err := Open(&b, t.TempDir()); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if left, _ := os.ReadDir(outside); len(left) > 0 {
		t.Errorf("it wrote %v", left)
	}
	if err := Open(strings.NewReader("no tar at all"), t.TempDir()); err == nil {
		t.Error("something else is taken for a parcel")
	}
}
