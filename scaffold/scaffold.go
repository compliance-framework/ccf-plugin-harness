// Package scaffold writes the first files of an emulator, and of a conformance suite that is kept apart
// from it.
package scaffold

import (
	"bytes"
	"embed"
	"fmt"
	"go/format"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"text/template"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

//go:embed emulator validation
var templates embed.FS

// Harness is where a module gets this one from.
type Harness struct {
	Version string // of the requirement
	Path    string // of a checkout that takes its place; empty for a release
}

// Emulator is what the templates of an emulator need.
type Emulator struct {
	// Resolvers are for an operation of GraphQL the fields below it that can have a resolver, where they are not those of the
	// scope.
	Resolvers map[string][]string

	Plugin, Module string
	Harness        Harness
	SDK            string // the plugin's client library, for a comment
	Scope          *contract.Scope
	Routes         []Route
	Envelopes      []Envelope          // one for each specification of Routes
	KeyHeaders     []string            // for the auth api-key, when the operations do not say which headers carry the keys
	KeyParams      []string            // and which parameters of the query do
	TokenURL       string              // for the auth oauth2-client-credentials, when neither the plan nor the specification says it
	TokenFlow      string              // the other flow that the specification has it for; empty when it has still to be written
	JWTBearer      *contract.JWTBearer // for the auth jwt-bearer
	Resources      []contract.Resource
	Pages          map[string]contract.PageParams
	GRPC           bool // one of the specifications is protobuf
}

// KeyToWrite tells that nobody knows the header of the API key yet.
func (e Emulator) KeyToWrite() bool {
	return slices.Contains(e.KeyHeaders, contract.KeyHeaderToWrite)
}

// Envelope is the form of the errors of a specification. Without a template it has none, and without a schema
// alone it is that of a GraphQL specification.
type Envelope struct {
	Spec, Schema string
	Template     any // a JSON value
}

// Route is an address of the vendor: everything below a prefix, or one path.
type Route struct {
	Spec, Host, Prefix, Path string
	BasePath                 string   // what comes before the paths of the specification, when that does not say it
	Others                   []string // more hosts
	EndpointPrefix           string   // what the proxy's address has before the path, when two specifications share one
	OwnPaths                 bool     // a protobuf specification has its paths itself, and no form of errors
	OwnErrors                bool     // the specification has a prefix, and its protocol the form of errors
}

// view is an Emulator as the templates read it.
type view struct {
	Emulator
	HarnessVersion, HarnessPath string
	Operations                  []contract.ScopeOperation
	Fields                      []contract.ScopeOperation // the operations of GraphQL, which are fields of its root
	Bindings                    []string
	Exchanges                   []string // the operations that the kit answers itself
	OAuth2                      bool
	RateLimit                   bool
	Basic                       bool
	Signs                       bool      // the scope has jwt-bearer
	AWS                         bool      // and sigv4
	JWTToWrite                  bool      // nobody knows the token address yet
	Envelope                    *Envelope // the only one, which goes for every specification; nil: each has its own
}

func (e Emulator) view() view {
	v := view{Emulator: e, HarnessVersion: e.Harness.Version, HarnessPath: e.Harness.Path, Exchanges: slices.Sorted(maps.Values(e.Scope.Requests.TokenExchange)), OAuth2: slices.Contains(e.Scope.Auth, contract.AuthOAuth2),
		RateLimit: slices.Contains(e.Scope.Faults, contract.FaultRateLimit), Basic: slices.Contains(e.Scope.Auth, contract.AuthBasic)}
	alone := len(e.Routes) > 0 && !slices.ContainsFunc(e.Routes, func(r Route) bool { return !r.OwnPaths && !r.OwnErrors })
	v.RateLimit = v.RateLimit && !alone // the protocol has one form for it
	v.Signs = slices.Contains(e.Scope.Auth, contract.AuthJWTBearer)
	v.AWS = slices.Contains(e.Scope.Auth, contract.AuthSigV4)
	v.JWTToWrite = e.JWTBearer != nil && e.JWTBearer.TokenURL == contract.TokenURLToWrite
	switch {
	case alone:
	case len(e.Envelopes) == 0: // there is nothing to guess from yet
		v.Envelope = &Envelope{Schema: "#/components/schemas/error", Template: map[string]any{"message": "{{.Message}}"}}
	case len(e.Envelopes) == 1 && e.Envelopes[0].Schema != "":
		v.Envelope = &e.Envelopes[0]
	}
	for _, op := range e.Scope.Operations {
		if contract.IsGraphQL(op.ID) {
			if own, ok := e.Resolvers[op.ID]; ok {
				op.Fields = own
			}
			v.Fields = append(v.Fields, op)
		} else if !slices.Contains(v.Exchanges, op.ID) {
			v.Operations = append(v.Operations, op)
		}
		if op.Use != contract.UseAuth {
			v.Bindings = append(v.Bindings, op.ID)
		}
	}
	return v
}

// Write writes every file of a new emulator but its scope and its specifications.
func (e Emulator) Write(dir string) error { return write(dir, "emulator", e.view()) }

// Conformance writes an empty suite for an emulator into a folder of its module.
func (e Emulator) Conformance(dir string) error {
	return write(dir, "emulator/conformance", e.view())
}

// Validation writes a suite that is a module of its own, for somebody who has not seen the emulator's.
func (e Emulator) Validation(dir, emulatorPath string) error {
	if err := e.Conformance(dir); err != nil {
		return err
	}
	return write(dir, "validation", map[string]string{"EmulatorModule": e.Module, "EmulatorPath": emulatorPath, "HarnessVersion": e.Harness.Version, "HarnessPath": e.Harness.Path})
}

// write fills in the templates of a folder.
func write(dir, folder string, values any) error {
	return fs.WalkDir(templates, folder, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		text, err := fs.ReadFile(templates, name)
		if err != nil {
			return err
		}
		t, err := template.New(name).Option("missingkey=error").Funcs(encoders).Parse(string(text))
		if err != nil {
			return err
		}
		var out bytes.Buffer
		if err := t.Execute(&out, values); err != nil {
			return err
		}
		target := strings.TrimSuffix(strings.TrimPrefix(name, folder+"/"), ".tmpl")
		data := out.Bytes()
		if strings.HasSuffix(target, ".go") {
			if data, err = format.Source(data); err != nil {
				return fmt.Errorf("%s: %w", target, err)
			}
		}
		if target == "dockerignore" || target == "gitignore" { // go:embed leaves files with a dot out
			target = "." + target
		}
		target = filepath.Join(dir, filepath.FromSlash(target))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}

// targets are what a plugin's Makefile gets.
var targets = []struct{ name, help, command string }{
	{"emulator-run", "Start the emulator", "go -C emulator run ./cmd"},
	{"emulator-conformance", "Check the emulator against the vendor's specifications", "go -C emulator tool harness conformance run --dir ."},
}

// Makefile adds the targets of an emulator to a Makefile that lacks them. Everything that is there stays
// as it is.
func Makefile(have []byte) []byte {
	out := slices.Clone(have)
	for _, t := range targets {
		// A rule can name several targets, and name:= is a variable.
		rule := regexp.MustCompile(`(?m)^([^\t#=:]*\s)?` + regexp.QuoteMeta(t.name) + `(\s[^=:]*)?:([^=]|$)`)
		if rule.Match(have) {
			continue
		}
		if len(out) > 0 {
			if !bytes.HasSuffix(out, []byte("\n")) {
				out = append(out, '\n')
			}
			out = append(out, '\n')
		}
		out = fmt.Appendf(out, ".PHONY: %s\n%s: ## %s\n\t%s\n", t.name, t.name, t.help, t.command)
	}
	return out
}
