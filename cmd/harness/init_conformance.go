package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/codec/protobuf"
	"github.com/compliance-framework/ccf-plugin-harness/codec/smithy"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/scaffold"
)

func runInitConformance(e env, args []string) error {
	flags := flag.NewFlagSet("init conformance", flag.ContinueOnError)
	dir := flags.String("dir", "", "the emulator's folder: write conformance/ into it when it has none, and print the proposal")
	from := flags.String("from-emulator", "", "the folder of an emulator that somebody else wrote: write a suite that is apart from it, without a look at its own")
	out := flags.String("out", "", "with --from-emulator: the folder for that suite, which does not exist yet")
	if err := e.parse(flags, args); err != nil {
		return err
	}
	if (*dir == "") == (*from == "") || (*from == "") != (*out == "") {
		return usagef("init conformance: give --dir, or --from-emulator with --out")
	}
	emulator := *dir + *from
	folder, err := contract.Open(os.DirFS(emulator))
	if err != nil {
		return disagreed(err)
	}
	proposal, err := proposalOf(folder)
	if err != nil {
		return err
	}
	parents, err := otherParents(os.DirFS(emulator), folder)
	if err != nil {
		return err
	}
	yesOrNo, err := byStatus(folder)
	if err != nil {
		return err
	}
	proposal = append(append(proposal, parents...), yesOrNo...)
	ctx := e.context()
	module, harness, err := e.modulesOf(ctx, emulator)
	if err != nil {
		return err
	}
	values := scaffold.Emulator{Plugin: folder.Scope.Plugin, Module: module, Harness: harness, Scope: folder.Scope, GRPC: folder.UsesProtobuf()}
	if *from != "" {
		return e.writeValidation(ctx, values, *from, *out, proposal)
	}
	suite := filepath.Join(*dir, "conformance")
	if _, err := os.Lstat(suite); errors.Is(err, fs.ErrNotExist) {
		if err := values.Conformance(suite); err != nil {
			return errors.Join(err, os.RemoveAll(suite))
		}
		fmt.Fprintf(e.stderr, "harness: wrote %s\n", suite)
	}
	if _, err = e.stdout.Write(proposal); err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "harness: when the bindings use a client library, get it, and then run: go mod tidy in %s\n", *dir)
	return nil
}

// modulesOf reads the go.mod of an emulator: its own name, and where it has the harness from.
func (e env) modulesOf(ctx context.Context, dir string) (string, scaffold.Harness, error) {
	program, err := exec.LookPath("go")
	if err != nil {
		return "", scaffold.Harness{}, usagef("init: a module needs go: %w", err)
	}
	read := exec.CommandContext(ctx, program, "mod", "edit", "-json")
	read.Dir, read.Env, read.Stderr = dir, e.environ, e.stderr
	data, err := read.Output()
	if err != nil {
		return "", scaffold.Harness{}, usagef("init: go.mod of %s: %w", dir, err)
	}
	var mod struct {
		Module  struct{ Path string }
		Require []struct{ Path, Version string }
		Replace []struct{ Old, New struct{ Path string } }
	}
	if err := json.Unmarshal(data, &mod); err != nil {
		return "", scaffold.Harness{}, err
	}
	var h scaffold.Harness
	for _, r := range mod.Require {
		if r.Path == harnessModule {
			h.Version = r.Version
		}
	}
	for _, r := range mod.Replace {
		if r.Old.Path != harnessModule {
			continue
		}
		if h.Path = r.New.Path; !filepath.IsAbs(h.Path) {
			if h.Path, err = filepath.Abs(filepath.Join(dir, h.Path)); err != nil {
				return "", h, err
			}
		}
	}
	if h.Version == "" {
		return "", h, usagef("init: go.mod of %s does not require %s", dir, harnessModule)
	}
	return mod.Module.Path, h, nil
}

// writeValidation writes a suite apart from the emulator, with a copy of the contract files to read.
func (e env) writeValidation(ctx context.Context, values scaffold.Emulator, from, out string, proposal []byte) error {
	if _, err := os.Lstat(out); !errors.Is(err, fs.ErrNotExist) {
		return usagef("init conformance: %s is there already", out)
	}
	path, err := filepath.Abs(from)
	if err != nil {
		return err
	}
	err = values.Validation(out, path)
	for _, name := range []string{contract.ScopeFile, contract.LockFile, contract.ConfigFile} {
		if err == nil {
			err = copyFile(filepath.Join(from, name), filepath.Join(out, "contract", name))
		}
	}
	if err == nil {
		err = os.CopyFS(filepath.Join(out, "contract", "spec"), os.DirFS(filepath.Join(from, "spec")))
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(out, "proposal.yaml"), proposal, 0o644)
	}
	if err == nil {
		err = e.goModTidy(ctx, out)
	}
	if err != nil {
		return errors.Join(err, os.RemoveAll(out)) // it was not there before
	}
	fmt.Fprintf(e.stderr, "harness: wrote %s. Fill in its cases and bindings, run go mod tidy in it, then: harness conformance run --suite %s --dir %s\n", out, out, from)
	return nil
}

func copyFile(from, to string) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	return os.WriteFile(to, data, 0o644)
}

// proposed is what the specification's example of an answer looks like.
type proposed struct {
	Repairs []string       `yaml:"repairs"`
	Object  map[string]any `yaml:"object"`
}

// whole writes the numbers in an object that have no fraction as such: 217723378 and not 2.17723378e+08.
func whole(v any) any {
	switch v := v.(type) {
	case float64:
		if v == math.Trunc(v) && math.Abs(v) < 1<<53 {
			return int64(v)
		}
	case []any:
		for i := range v {
			v[i] = whole(v[i])
		}
	case map[string]any:
		for name := range v {
			v[name] = whole(v[name])
		}
	}
	return v
}

// proposalOf writes an object for every operation that is read and answers with some.
func proposalOf(folder *contract.Folder) ([]byte, error) {
	all := map[string]proposed{}
	var fields []string
	madeUp := false
	for id, spec := range folder.Specs {
		var from interface {
			Example(id string) (object map[string]any, repairs []string, ok bool)
		}
		var err error
		switch spec.Format {
		case contract.FormatOpenAPI:
			from, err = openapi.New(folder, id)
		case contract.FormatProtobuf:
			from, err = protobuf.New(folder, id)
		case contract.FormatSmithy:
			var c *smithy.Codec
			if c, err = smithy.New(folder, id); err == nil {
				from, madeUp = c, true
			}
		default:
			for _, op := range folder.Scope.Operations {
				if op.Spec == id {
					fields = append(fields, op.ID)
				}
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, op := range folder.Scope.Operations {
			if op.Spec != id || op.Use != contract.UseRead {
				continue
			}
			if object, repairs, ok := from.Example(op.ID); ok {
				if repairs == nil {
					repairs = []string{}
				}
				whole(object)
				all[op.ID] = proposed{repairs, object}
			}
		}
	}
	var out bytes.Buffer
	out.WriteString(`# An object for each operation, from the vendor's own example, as a start for scenarios/baseline.yaml.
`)
	if folder.UsesProtobuf() {
		out.WriteString("# A .proto file has no examples, so the values of its messages are made up.\n")
	}
	if madeUp {
		out.WriteString("# For AWS the objects are made of the shapes of its model, and their values are made up.\n")
	}
	out.WriteString(`# repairs says what did not fit the schema and was changed. Look at every value: change the names to made-up
# ones such as example-org, and write numbers and node ids as { $id: ... }.
`)
	if slices.Sort(fields); len(fields) > 0 {
		out.WriteString("# A GraphQL schema has no examples, so nothing is proposed for " + strings.Join(fields, ", ") + `. An object of
# scenarios/baseline.yaml needs each plain field that the plugin's queries ask for: one that is missing is a gap then.
`)
	}
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	err := enc.Encode(map[string]any{"operations": all})
	return out.Bytes(), errors.Join(err, enc.Close())
}

// byStatus proposes a case for each operation whose good answers have no body, so that its status is all that it says. The
// values are only known to who writes the baseline. It is empty when there is none.
func byStatus(folder *contract.Folder) ([]byte, error) {
	cases := map[string]any{}
	for id, spec := range folder.Specs {
		if spec.Format != contract.FormatOpenAPI {
			continue
		}
		c, err := openapi.New(folder, id)
		if err != nil {
			return nil, err
		}
		for _, op := range folder.Scope.Operations {
			statuses, ok := c.SaysByStatus(op.ID)
			if op.Spec != id || op.Use != contract.UseRead || !ok {
				continue
			}
			params, last := map[string]any{}, ""
			for _, p := range c.Params(op.ID) {
				if p.Required {
					params[p.Name], last = strings.ToUpper(p.Name), p.Name
				}
			}
			answers := map[int]any{}
			for _, status := range statuses {
				answers[status] = map[string]any{}
				if last != "" {
					answers[status] = map[string]any{last: fmt.Sprintf("%s-WITH-%d", strings.ToUpper(last), status)}
				}
			}
			delete(params, last)
			cases[op.ID] = map[string]any{"params": params, "answers": answers}
		}
	}
	if len(cases) == 0 {
		return nil, nil
	}
	var out bytes.Buffer
	out.WriteString("# For conformance/cases.yaml: the good answers of these operations have no body, so the status is what they say. Give each status\n# values of scenarios/baseline.yaml that lead to it, in the place of the names in capitals.\n")
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	err := enc.Encode(map[string]any{"answers": map[string]any{"operations": cases}})
	return out.Bytes(), errors.Join(err, enc.Close())
}

// otherParents proposes a case with another parent for each method that lists what a parent has, when the baseline has two.
// Without one nothing shows that an emulator looks at more than whether the parent is there. It is empty when there is none.
func otherParents(emulator fs.FS, folder *contract.Folder) ([]byte, error) {
	const file = "scenarios/baseline.yaml"
	data, err := fs.ReadFile(emulator, file)
	if err != nil {
		return nil, nil // it is not written yet
	}
	baseline, err := contract.ParseScenario(file, data)
	if err != nil {
		return nil, nil // scenario check says what is wrong with it
	}
	cases := map[string]any{}
	for id, spec := range folder.Specs {
		if spec.Format != contract.FormatProtobuf {
			continue
		}
		c, err := protobuf.New(folder, id)
		if err != nil {
			return nil, err
		}
		for _, op := range folder.Scope.Operations {
			hasParent := slices.ContainsFunc(c.Params(op.ID), func(p codec.Param) bool { return p.Name == "parent" })
			if op.Spec != id || op.Use != contract.UseRead || !hasParent {
				continue
			}
			for _, r := range folder.Config.Resources {
				if r.Parent == "" || r.Schema == "" || len(c.PlacesOf(op.ID, r.Schema, true)) != 1 {
					continue
				}
				if parent, empty := otherParent(baseline, folder.Config.Resources, r); parent != "" {
					expect := map[string]any{"resource": r.Name, "parent": parent}
					if empty {
						expect["empty"] = true
					}
					cases[op.ID] = map[string]any{"params": map[string]any{"parent": parent}, "expect": expect}
				}
			}
		}
	}
	if len(cases) == 0 {
		return nil, nil
	}
	var out bytes.Buffer
	out.WriteString("# A start for conformance/cases/other-parent.yaml: without a case for a second parent nothing shows that the emulator follows\n# it. Add what else the method needs, and take the parent that cases.yaml does not have.\n")
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	err = enc.Encode(map[string]any{"cases": map[string]any{"apiVersion": "harness.ccf.dev/v1alpha1", "kind": "ConformanceCases", "operations": cases}})
	return out.Bytes(), errors.Join(err, enc.Close())
}

// otherParent finds a parent beside the first one that has objects of a resource: one without any, or else with others.
func otherParent(baseline *contract.Scenario, all []contract.Resource, of contract.Resource) (parent string, empty bool) {
	var having, without []string
	for _, entry := range baseline.State[of.Name] {
		if entry.Object != nil && entry.Parent != "" && !slices.Contains(having, entry.Parent) {
			having = append(having, entry.Parent)
		}
	}
	for _, r := range all {
		if r.Name != of.Parent || len(r.Key) != 1 {
			continue
		}
		for _, entry := range baseline.State[r.Name] {
			if name, _ := entry.Object[r.Key[0]].(string); name != "" && entry.Repeat == 0 && r.Parent == "" && !slices.Contains(having, name) {
				without = append(without, name)
			}
		}
	}
	switch {
	case len(having) == 0:
		return "", false
	case len(without) > 0:
		return without[0], true
	case len(having) > 1:
		return having[1], false
	}
	return "", false
}
