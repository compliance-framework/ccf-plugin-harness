package scaffold

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"text/template"
	"text/template/parse"

	"go.yaml.in/yaml/v3"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
)

func TestMain(m *testing.M) { offline.Main(m) }

// Every value in every template goes through the encoder of its language.
func TestNoTemplatePastesAValue(t *testing.T) {
	values := 0
	var look func(file string, n parse.Node)
	look = func(file string, n parse.Node) {
		switch n := n.(type) {
		case *parse.ListNode:
			if n != nil {
				for _, one := range n.Nodes {
					look(file, one)
				}
			}
		case *parse.IfNode:
			look(file, n.List)
			look(file, n.ElseList)
		case *parse.RangeNode:
			look(file, n.List)
			look(file, n.ElseList)
		case *parse.WithNode:
			look(file, n.List)
			look(file, n.ElseList)
		case *parse.ActionNode:
			first := n.Pipe.Cmds[len(n.Pipe.Cmds)-1].Args[0]
			if _, ok := first.(*parse.StringNode); ok {
				return // a text of the template's own
			}
			values++
			if name, ok := first.(*parse.IdentifierNode); !ok || encoders[name.Ident] == nil {
				t.Errorf("%s: %s is written as it is", file, n)
			}
		}
	}
	err := fs.WalkDir(templates, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := templates.ReadFile(name)
		if err != nil {
			return err
		}
		parsed, err := template.New(name).Funcs(encoders).Parse(string(data))
		if err == nil {
			look(name, parsed.Root)
		}
		return err
	})
	if err != nil || values < 10 {
		t.Errorf("%d values, %v", values, err)
	}
}

// Whatever a plan holds, it stays a value.
func TestHostileValues(t *testing.T) {
	const evil = "x], prefix: / }\nrequiredResponseHeaders: [\"X\"] # \" ' \\ \x00 \u2028 {{.}} {{\"a\"}}"
	dir := t.TempDir()
	e := Emulator{Plugin: "plugin-x\nfunc init() { panic(1) }", Module: `example.com/x"y`, Harness: Harness{"v0.0.0", "/x/har ness // (y)\n)"}, SDK: "a\u2028b\nimport \"os/exec\"",
		Scope:  &contract.Scope{Operations: []contract.ScopeOperation{{ID: evil, Docs: "https://x\n}\nvar _ = 1"}}, Faults: []string{contract.FaultRateLimit}},
		Routes: []Route{{Spec: evil, Host: evil, Prefix: evil, BasePath: evil}, {Spec: evil, Host: evil, Path: evil}}, Envelopes: []Envelope{{evil, evil, map[string]any{evil: evil}}, {Spec: "b" + evil}}}
	if err := e.Write(dir); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	config := struct {
		Routes []struct {
			Spec, Prefix, Path string
			Hosts              []string
		}
		ErrorEnvelopes map[string]struct {
			Schema   string
			Template map[string]string
			None     bool
		} `yaml:"errorEnvelopes"`
		RequiredResponseHeaders []string `yaml:"requiredResponseHeaders"`
	}{}
	if err := yaml.Unmarshal([]byte(read("harness.yaml")), &config); err != nil {
		t.Fatalf("%v\n%s", err, read("harness.yaml"))
	}
	if r := config.Routes; len(r) != 2 || r[0].Spec != evil || r[0].Prefix != evil || r[0].Hosts[0] != evil || r[1].Path != evil || r[1].Prefix != "" || len(config.RequiredResponseHeaders) != 0 {
		t.Errorf("the routes are %q", r)
	}
	if own := config.ErrorEnvelopes[evil]; own.Schema != evil || own.Template[evil] != evil || !config.ErrorEnvelopes["b"+evil].None {
		t.Errorf("the envelopes are %v", config.ErrorEnvelopes)
	}
	for _, name := range []string{"emulator.go", "cmd/main.go", "handlers/handlers.go", "conformance/suite_test.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), name, read(name), 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Imports {
			if strings.Contains(d.Path.Value, "os/exec") {
				t.Errorf("%s has an import of its own", name)
			}
		}
		if strings.Contains(read(name), "\nvar _ = 1") || strings.Contains(read(name), "\nfunc init()") {
			t.Errorf("%s has code from the plan", name)
		}
	}
	if want := `=> "/x/har ness // (y)\n)"` + "\n"; !strings.HasSuffix(read("go.mod"), want) || !strings.HasPrefix(read("go.mod"), `module "example.com/x\"y"`+"\n") {
		t.Errorf("go.mod is\n%s", read("go.mod"))
	}
}

// Go itself reads what is written for a checkout below a folder with a space in its name.
func TestAPathWithASpace(t *testing.T) {
	dir := t.TempDir()
	e := Emulator{Plugin: "plugin-x", Module: "example.com/x/emulator", Harness: Harness{"v0.0.0", "/x/har ness"}, Scope: &contract.Scope{}}
	if err := e.Write(dir); err != nil {
		t.Fatal(err)
	}
	apart := t.TempDir()
	if err := e.Validation(apart, "/x/sp ace/emulator"); err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]string{dir: `"Path": "/x/har ness"`, apart: `"Path": "/x/sp ace/emulator"`} {
		cmd := exec.CommandContext(t.Context(), "go", "mod", "edit", "-json", "go.mod")
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), want) || !strings.Contains(string(out), `"Path": "/x/har ness"`) {
			t.Errorf("%v\n%s", err, out)
		}
	}
}
