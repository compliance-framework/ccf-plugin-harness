package tools

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
)

func TestMain(m *testing.M) { offline.Main(m) }

// The list that the image is built with is one, and names what the design has.
func TestTheListOfTheImage(t *testing.T) {
	data, err := os.ReadFile("../../e2e/stack/tools.yaml")
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tool := range pinned {
		names[tool.Name] = true
	}
	for _, want := range []string{"opa", "goreleaser", "gooci"} {
		if !names[want] {
			t.Errorf("%s is missing", want)
		}
	}
}

const good = `apiVersion: harness.ccf.dev/v1alpha1
kind: Tools
tools:
  - name: opa
    version: 1.2.3
    module: example.com/opa
    licence: { spdx: MIT, member: LICENSE }
    files:
      amd64: { url: "https://example.com/a", sha256: HASH, member: opa }
      arm64: { url: "https://example.com/b", sha256: HASH, member: opa }
`

func TestParseRefuses(t *testing.T) {
	list := strings.ReplaceAll(good, "HASH", strings.Repeat("0a", 32))
	if _, err := Parse([]byte(list)); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"another kind":             {"kind: Tools", "kind: Tool"},
		"an unknown key":           {"version: 1.2.3", "version: 1.2.3\n    edition: 1"},
		"a version with a v":       {"1.2.3", "v1.2.3"},
		"a name with a slash":      {"name: opa", "name: ../opa"},
		"no checksum":              {", sha256: " + strings.Repeat("0a", 32) + ", member: opa }\n      arm64", " }\n      arm64"},
		"a missing architecture":   {"      arm64", "      riscv"},
		"a third architecture":     {"      arm64", "      riscv64: { url: \"https://example.com/c\" }\n      arm64"},
		"an address without TLS":   {"https://example.com/a", "http://example.com/a"},
		"a licence without a text": {", member: LICENSE", ""},
	} {
		t.Run(name, func(t *testing.T) {
			changed := strings.Replace(list, change[0], change[1], 1)
			if changed == list {
				t.Fatal("the change changes nothing")
			}
			if _, err := Parse([]byte(changed)); err == nil {
				t.Error("it is taken")
			}
		})
	}
}

func archive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zipped := gzip.NewWriter(&b)
	w := tar.NewWriter(zipped)
	for name, text := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(text)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestFetch(t *testing.T) {
	packed := archive(t, map[string]string{"tool": "the program", "LICENSE": "the licence"})
	served := map[string][]byte{"/packed": packed, "/plain": []byte("the program"), "/licence": []byte("the licence")}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := served[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if _, err := w.Write(data); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	hash := func(path string) string { return fmt.Sprintf("%x", sha256.Sum256(served[path])) }
	download := func(path, member string) map[string]File {
		return map[string]File{"arm64": {URL: server.URL + path, SHA256: hash(path), Member: member}}
	}

	for name, tool := range map[string]Tool{
		"an archive": {Name: "x", Licence: &Licence{SPDX: "MIT", Member: "LICENSE"}, Files: download("/packed", "tool")},
		"a program":  {Name: "x", Licence: &Licence{SPDX: "MIT", URL: server.URL + "/licence", SHA256: hash("/licence")}, Files: download("/plain", "")},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := Fetch(t.Context(), server.Client(), tool, "arm64", dir); err != nil {
				t.Fatal(err)
			}
			for path, want := range map[string]string{"tools/x": "the program", "licences/x": "the licence"} {
				if got, err := os.ReadFile(filepath.Join(dir, path)); err != nil || string(got) != want {
					t.Errorf("%s has %q, %v", path, got, err)
				}
			}
			if info, err := os.Stat(filepath.Join(dir, "tools/x")); err != nil || info.Mode().Perm() != 0o755 {
				t.Errorf("the program cannot be run by everybody: %v, %v", info.Mode(), err)
			}
		})
	}

	other := strings.Repeat("0", 64)
	for name, tool := range map[string]Tool{
		"another checksum":             {Name: "x", Files: map[string]File{"arm64": {URL: server.URL + "/plain", SHA256: other}}},
		"another checksum, licence":    {Name: "x", Licence: &Licence{URL: server.URL + "/licence", SHA256: other}, Files: download("/plain", "")},
		"a member that is not there":   {Name: "x", Files: download("/packed", "tol")},
		"a file that is not there":     {Name: "x", Files: map[string]File{"arm64": {URL: server.URL + "/gone", SHA256: hash("/plain")}}},
		"an architecture without file": {Name: "x", Files: map[string]File{}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := Fetch(t.Context(), server.Client(), tool, "arm64", t.TempDir()); err == nil {
				t.Error("it is taken")
			}
		})
	}
}
