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

	"go.yaml.in/yaml/v3"

	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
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
	ctx := e.context()
	module, harness, err := e.modulesOf(ctx, emulator)
	if err != nil {
		return err
	}
	values := scaffold.Emulator{Plugin: folder.Scope.Plugin, Module: module, Harness: harness, Scope: folder.Scope}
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
	_, err = e.stdout.Write(proposal)
	return err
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
	fmt.Fprintf(e.stderr, "harness: wrote %s. Fill in its cases and bindings, then: harness conformance run --suite %s --dir %s\n", out, out, from)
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
	for id, spec := range folder.Specs {
		if spec.Format != contract.FormatOpenAPI {
			continue
		}
		codec, err := openapi.New(folder, id)
		if err != nil {
			return nil, err
		}
		for _, op := range folder.Scope.Operations {
			if op.Spec != id || op.Use != contract.UseRead {
				continue
			}
			if object, repairs, ok := codec.Example(op.ID); ok {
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
# repairs says what did not fit the schema and was changed. Look at every value: change the names to made-up
# ones such as example-org, and write numbers and node ids as { $id: ... }.
`)
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	err := enc.Encode(map[string]any{"operations": all})
	return out.Bytes(), errors.Join(err, enc.Close())
}
