package kittest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const harnessModule = "github.com/compliance-framework/ccf-plugin-harness"

// harmless are the packages of the standard library that open no connection and start no program. A name that
// ends with /... has all below it. What is not here is refused: a list of the ways out would never be complete.
var harmless = []string{
	"bufio", "bytes", "cmp", "compress/...", "container/...", "context", "crypto", "crypto/aes", "crypto/cipher", "crypto/ecdsa", "crypto/ed25519", "crypto/elliptic",
	"crypto/hmac", "crypto/md5", "crypto/rand", "crypto/rsa", "crypto/sha1", "crypto/sha256", "crypto/sha512", "crypto/subtle", "crypto/x509", "crypto/x509/pkix",
	"embed", "encoding/...", "errors", "flag", "fmt", "hash/...", "html", "io", "io/fs", "iter", "log", "log/slog", "maps", "math/...", "mime", "mime/multipart",
	"net/netip", "net/url", "path", "path/filepath", "regexp/...", "runtime/debug", "slices", "sort", "strconv", "strings", "sync/...", "text/...", "time", "unicode/...", "unique",
}

// some are packages of which an emulator needs a part, with the names that it may use.
var some = map[string]*regexp.Regexp{
	"net/http": regexp.MustCompile(`^(Method|Status|SameSite)[A-Za-z]*$|^(Handler|HandlerFunc|Header|ResponseWriter|Request|Cookie|SetCookie|CanonicalHeaderKey|DetectContentType|ErrAbortHandler|MaxBytesReader|ParseTime|TimeFormat)$`),
	"os":       regexp.MustCompile(`^(Args|DirFS|Err[A-Za-z]*|Exit|Getenv|LookupEnv|IsNotExist|Open|ReadDir|ReadFile|Stat|Stderr|Stdin|Stdout)$`),
}

// ownCode is what the harness has for an emulator. Its other packages download specifications and dial.
var ownCode = []string{harnessModule + "/kit", harnessModule + "/contract"}

// NoOutboundCalls fails the test when the module in a folder can open a connection: an emulator answers and
// calls nobody. It reads every file but the tests, and wants each package that they import, and each name of
// net/http and os, to be one of those that are known to call nobody. Any other package has to be allowed by
// its path, and those below it are then too.
//
// It reads the packages of the module, wherever in the folder they are, testdata too when somebody imports it. A
// module inside the folder is another one: what is built of it can come from somewhere else. What an allowed
// module does it cannot see, so allow one after you have read it. While an emulator runs under kittest or the
// conformance suite, a client in it that goes by the proxy variables ends in the trap.
func NoOutboundCalls(t testing.TB, dir string, allowed ...string) {
	t.Helper()
	found, err := outboundCalls(dir, allowed)
	if err != nil {
		t.Fatalf("kittest: %v", err)
	}
	for _, f := range found {
		t.Errorf("kittest: %s", f)
	}
}

func outboundCalls(dir string, allowed []string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return nil, err
	}
	own := ""
	for line := range strings.Lines(string(data)) {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			own = strings.Trim(strings.TrimSpace(name), `"`)
			break
		}
	}
	if own == "" {
		return nil, fmt.Errorf("%s names no module", filepath.Join(dir, "go.mod"))
	}
	r := &reader{dir: dir, own: own, allowed: append(slices.Clone(allowed), ownCode...), files: token.NewFileSet(), read: map[string]bool{}}
	err = filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		if d.Name() == "testdata" || d.Name() == "vendor" || name != dir && isModule(name) {
			return fs.SkipDir // read when somebody imports it
		}
		return r.folder(name)
	})
	for err == nil && len(r.imported) > 0 {
		next := r.imported[0]
		r.imported = r.imported[1:]
		err = r.follow(next.name, next.at)
	}
	return r.found, err
}

func isModule(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "go.mod"))
	return err == nil
}

// reader reads the packages of a module.
type reader struct {
	dir, own string // the folder of the module, and its path
	allowed  []string
	files    *token.FileSet
	read     map[string]bool // by folder
	imported []imported      // packages of the module that a file needs
	found    []string
}

type imported struct{ name, at string }

// follow reads a package of the module that somebody imports, where the walk did not come by.
func (r *reader) follow(name, at string) error {
	folder := r.dir
	for part := range strings.SplitSeq(strings.TrimPrefix(strings.TrimPrefix(name, r.own), "/"), "/") {
		if folder = filepath.Join(folder, part); part != "" && isModule(folder) {
			r.found = append(r.found, fmt.Sprintf("%s: imports %s, which is a module of its own. %s", at, name, howToAllow(name)))
			return nil
		}
	}
	if r.read[folder] {
		return nil
	}
	if info, err := os.Stat(folder); err != nil || !info.IsDir() {
		r.found = append(r.found, fmt.Sprintf("%s: imports %s, and there is no such folder. %s", at, name, howToAllow(name)))
		return nil
	}
	return r.folder(folder)
}

func howToAllow(name string) string {
	return fmt.Sprintf("When you have read it, allow it: NoOutboundCalls(t, dir, %q)", name)
}

// folder reads the files of one package.
func (r *reader) folder(dir string) error {
	r.read[dir] = true
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := filepath.Join(dir, e.Name())
		if slices.Contains([]string{".s", ".S", ".c", ".cc", ".cpp", ".cxx", ".m", ".mm", ".syso", ".swig", ".swigcxx"}, filepath.Ext(name)) {
			r.found = append(r.found, name+": is no Go, and nobody can tell what it does")
		}
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(r.files, name, nil, parser.SkipObjectResolution|parser.ParseComments)
		if err != nil {
			return err
		}
		r.callsOf(file)
	}
	return nil
}

func (r *reader) callsOf(file *ast.File) {
	add := func(at ast.Node, format string, args ...any) {
		r.found = append(r.found, fmt.Sprintf("%s: ", r.files.Position(at.Pos()))+fmt.Sprintf(format, args...))
	}
	local := map[string]string{} // the import path by the name that the file uses, of those with rules for names
	for _, spec := range file.Imports {
		name, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue // the parser takes no such file
		}
		if below(name, r.allowed) || isHarmless(name) {
			continue
		}
		if below(name, []string{r.own}) {
			r.imported = append(r.imported, imported{name, r.files.Position(spec.Pos()).String()})
			continue
		}
		if some[name] == nil {
			add(spec, "imports %s, which is not known to call nobody. %s", name, howToAllow(name))
			continue
		}
		as := path.Base(name)
		if spec.Name != nil {
			as = spec.Name.Name
		}
		if as == "." {
			add(spec, "imports %s without a name", name)
		}
		local[as] = name
	}
	for _, group := range file.Comments {
		for _, c := range group.List {
			if strings.HasPrefix(c.Text, "//go:linkname") {
				add(c, "links to a name of another package")
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			if x, ok := s.X.(*ast.Ident); ok && local[x.Name] != "" && !some[local[x.Name]].MatchString(s.Sel.Name) {
				add(s, "uses %s.%s, which is not known to call nobody. An emulator needs no such name", local[x.Name], s.Sel.Name)
			}
		}
		return true
	})
}

func isHarmless(name string) bool {
	return slices.ContainsFunc(harmless, func(h string) bool {
		all, isTree := strings.CutSuffix(h, "/...")
		return name == h || isTree && (name == all || strings.HasPrefix(name, all+"/"))
	})
}

func below(name string, paths []string) bool {
	return slices.ContainsFunc(paths, func(p string) bool { return name == p || strings.HasPrefix(name, p+"/") })
}
