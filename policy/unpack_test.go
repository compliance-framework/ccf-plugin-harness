package policy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// packed is a bundle with these files, each a name and a text; a name that ends with @ is a link.
func packed(t *testing.T, zip bool, entries ...string) []byte {
	t.Helper()
	var plain, zipped bytes.Buffer
	w := tar.NewWriter(&plain)
	for i := 0; i < len(entries); i += 2 {
		h := &tar.Header{Typeflag: tar.TypeReg, Name: entries[i], Mode: 0o600, Size: int64(len(entries[i+1]))}
		if name, link := strings.CutSuffix(entries[i], "@"); link {
			h = &tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: entries[i+1]}
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := w.Write([]byte(entries[i+1])); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if !zip {
		return plain.Bytes()
	}
	z := gzip.NewWriter(&zipped)
	if _, err := z.Write(plain.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return zipped.Bytes()
}

func TestUnpack(t *testing.T) {
	const rego = "package compliance_framework.a\n"
	whole := packed(t, true, "/data.json", "{}", "/policies/a.rego", rego)
	for name, tc := range map[string]struct {
		bundle  []byte
		outside bool
		fails   string
	}{
		"of opa build":                {whole, false, ""},
		"not zipped, and other names": {packed(t, false, "./policies/a.rego", rego, "/.manifest", `{"roots": []}`), false, ""},
		"data that no agent loads":    {packed(t, true, "/data.json", `{"late": {"days": 3}}`, "/policies/a.rego", rego), true, ""},
		"no data at all":              {packed(t, true, "/policies/a.rego", rego), false, ""},
		"data with nothing in it":     {packed(t, true, "/data.json", "{\"late\": {\"deep\": {}}}\n", "/policies/a.rego", rego), false, ""},
		"data that is false":          {packed(t, true, "/data.json", `{"late": {"strict": false}}`, "/policies/a.rego", rego), true, ""},
		"without the folder":          {packed(t, true, "/data.json", "{}", "/late/a.rego", rego), false, "it has no folder policies/"},
		"the folder is deeper":        {packed(t, true, "/x/policies/a.rego", rego), false, "it has no folder policies/"},
		"a file of that name":         {packed(t, true, "/policies", rego), false, "it has no folder policies/"},
		"a way out":                   {packed(t, true, "/policies/../../a.rego", rego), false, "it has no folder policies/"},
		"a link":                      {packed(t, true, "/policies/a.rego", rego, "/policies/b.rego@", "a.rego"), false, "policies/b.rego is no regular file"},
		"no bundle":                   {[]byte("hello"), false, "it is no bundle"},
		"one that ends in the middle": {whole[:len(whole)/2], false, "it is no bundle"},
		"nothing in it":               {packed(t, true), false, "it has no folder policies/"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			to := filepath.Join(dir, "to")
			folder, outside, err := Unpack(tc.bundle, to)
			if tc.fails != "" {
				if err == nil || !strings.Contains(err.Error(), tc.fails) {
					t.Errorf("got %v, want %q", err, tc.fails)
				}
				if found, _ := filepath.Glob(filepath.Join(dir, "*.rego")); len(found) > 0 {
					t.Errorf("it writes %q", found)
				}
				return
			}
			if err != nil || outside != tc.outside || folder != filepath.Join(to, "policies") {
				t.Fatalf("got %q, %v, %v", folder, outside, err)
			}
			if text, err := os.ReadFile(filepath.Join(folder, "a.rego")); err != nil || string(text) != rego {
				t.Errorf("got %q, %v", text, err)
			}
			if all, _ := os.ReadDir(to); len(all) != 1 {
				t.Errorf("it writes %v", all)
			}
		})
	}
}
