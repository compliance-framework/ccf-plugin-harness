package kittest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func module(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	files["go.mod"] = "module example.com/plugin/emulator\n\ngo 1.26\n"
	for name, text := range files {
		name = filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestNoOutboundCalls(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"an emulator": {map[string]string{
			"a.go":            "package a\n\nimport (\n\t\"net/http\"\n\n\t\"example.com/plugin/emulator/b\"\n\t\"github.com/compliance-framework/ccf-plugin-harness/kit\"\n)\n\nvar _ = kit.JSON(http.StatusOK, b.X)\n",
			"b/b.go":          "package b\n\nvar X = 1\n",
			"a_test.go":       "package a\n\nimport \"net/http\"\n\nvar _, _ = http.Get(\"x\")\n",
			"other/go.mod":    "module other\n",
			"other/o.go":      "package other\n\nimport \"os/exec\"\n\nvar _ = exec.Command\n",
			"testdata/bad.go": "no go",
		}, nil},
		"a client": {map[string]string{"h/a.go": "package a\n\nimport \"net/http\"\n\nfunc f() { http.Get(\"x\"); _ = http.DefaultClient }\n"},
			[]string{"a.go:5:12: uses net/http.Get, which is not known to call nobody. An emulator needs no such name", "uses net/http.DefaultClient"}},
		"a client of its own":         {map[string]string{"a.go": "package a\n\nimport \"net/http\"\n\nvar c http.Client\n"}, []string{"uses net/http.Client"}},
		"another name":                {map[string]string{"a.go": "package a\n\nimport h \"net/http\"\n\nvar _ = h.Get\n"}, []string{"uses net/http.Get"}},
		"no name":                     {map[string]string{"a.go": "package a\n\nimport . \"net/http\"\n\nvar _ = Get\n"}, []string{"imports net/http without a name"}},
		"a program":                   {map[string]string{"a.go": "package a\n\nimport \"os\"\n\nvar _ = os.StartProcess\n"}, []string{"uses os.StartProcess"}},
		"assembly":                    {map[string]string{"a.s": "TEXT"}, []string{"a.s: is no Go"}},
		"a linked name":               {map[string]string{"a.go": "package a\n\n//go:linkname get net/http.Get\nfunc get()\n"}, []string{"links to a name"}},
		"one that was allowed":        {map[string]string{"a.go": "package a\n\nimport _ \"example.net/x/y\"\n"}, nil},
		"its own testdata":            {map[string]string{"a.go": "package a\n\nimport _ \"example.com/plugin/emulator/testdata/c\"\n", "testdata/c/c.go": "package c\n\nimport _ \"example.com/plugin/emulator/x/vendor/d\"\n", "x/vendor/d/d.go": "package d\n\nimport \"net/http\"\n\nvar _ = http.Get\n"}, []string{"d.go:5:9: uses net/http.Get"}},
		"a harmless testdata":         {map[string]string{"a.go": "package a\n\nimport _ \"example.com/plugin/emulator/testdata/c\"\n", "testdata/c/c.go": "package c\n\nimport _ \"example.com/plugin/emulator\"\n"}, nil},
		"a module inside":             {map[string]string{"a.go": "package a\n\nimport _ \"example.com/plugin/emulator/client/v2\"\n", "client/go.mod": "module example.com/plugin/emulator/client\n", "client/v2/c.go": "package v2\n"}, []string{"a.go:3:8: imports example.com/plugin/emulator/client/v2, which is a module of its own. When you have read it, allow it: NoOutboundCalls(t, dir, \"example.com/plugin/emulator/client/v2\")"}},
		"a package that is not there": {map[string]string{"a.go": "package a\n\nimport _ \"example.com/plugin/emulator/none\"\n"}, []string{"imports example.com/plugin/emulator/none, and there is no such folder"}},
		"what an emulator needs":      {map[string]string{"a.go": "package a\n\nimport (\n\t\"encoding/json\"\n\t\"math/rand/v2\"\n\t\"net/http\"\n\t\"net/url\"\n\t\"os\"\n\t\"sync/atomic\"\n\n\t\"github.com/compliance-framework/ccf-plugin-harness/contract\"\n\t\"github.com/compliance-framework/ccf-plugin-harness/kit/page\"\n)\n\nvar h http.Header\nvar _ = os.Getenv(http.MethodGet)\n"}, nil},
	} {
		got, err := outboundCalls(module(t, tc.files), []string{"example.net/x"})
		if err != nil || len(got) != len(tc.want) {
			t.Errorf("%s: got %q, %v, want %q", name, got, err, tc.want)
			continue
		}
		for i, want := range tc.want {
			if !strings.Contains(got[i], want) {
				t.Errorf("%s: got %q, want %q", name, got[i], want)
			}
		}
	}
	// go build follows a folder that is a link, and a walk does not.
	dir, other := module(t, map[string]string{"a.go": "package a\n\nimport _ \"example.com/plugin/emulator/l\"\n"}), module(t, map[string]string{"l/l.go": "package l\n\nimport _ \"net/smtp\"\n"})
	if err := os.Symlink(filepath.Join(other, "l"), filepath.Join(dir, "l")); err != nil {
		t.Fatal(err)
	}
	if got, err := outboundCalls(dir, nil); err != nil || len(got) != 1 || !strings.Contains(got[0], "imports net/smtp") {
		t.Errorf("a link: got %q, %v", got, err)
	}
	if got, err := outboundCalls(module(t, map[string]string{"a.go": "package a\n\nimport _ \"example.com/plugin/emulator/client\"\n", "client/go.mod": "module example.com/plugin/emulator/client\n"}), []string{"example.com/plugin/emulator/client"}); err != nil || len(got) != 0 {
		t.Errorf("a module inside that is allowed: got %q, %v", got, err)
	}
	// Every one of these leads out, or to a program that does.
	for _, name := range []string{
		"net", "net/http/httputil", "net/http/httptest", "net/http/cgi", "net/smtp", "net/rpc", "net/textproto", "crypto/tls", "log/syslog", "os/exec", "os/user", "syscall", "plugin", "unsafe", "C",
		"example.org/x", "nodot/x", "example.net/xy", "github.com/compliance-framework/ccf-plugin-harness/specs", "github.com/compliance-framework/ccf-plugin-harness/proxy", "github.com/compliance-framework/ccf-plugin-harness/kits",
	} {
		got, err := outboundCalls(module(t, map[string]string{"a.go": "package a\n\nimport _ \"" + name + "\"\n"}), []string{"example.net/x"})
		if err != nil || len(got) != 1 || !strings.Contains(got[0], "imports "+name+", which is not known to call nobody") {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
	for _, files := range []map[string]string{{"a.go": "no go"}} {
		if _, err := outboundCalls(module(t, files), nil); err == nil {
			t.Error("a file that is no Go is accepted")
		}
	}
	if _, err := outboundCalls(t.TempDir(), nil); err == nil {
		t.Error("a folder without a module is accepted")
	}
	r := &recorder{TB: t}
	NoOutboundCalls(r, module(t, map[string]string{"a.go": "package a\n\nimport _ \"net/smtp\"\n"}))
	if len(r.errors) != 1 {
		t.Errorf("got %q", r.errors)
	}
}
