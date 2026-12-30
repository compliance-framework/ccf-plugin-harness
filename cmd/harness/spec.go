package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

func (e env) specTool(dir string) *specs.Tool {
	return &specs.Tool{Dir: dir, Download: &specs.Downloader{Transport: e.transport},
		Note: func(text string) { fmt.Fprintln(e.stderr, "harness: note:", text) }}
}

// disagreed gives files that do not agree the exit code of a failed check.
func disagreed(err error) error {
	if _, ok := errors.AsType[*contract.MismatchError](err); ok {
		return &exitError{code: exitGate, err: err}
	}
	return err
}

func runSpecPin(e env, args []string) error {
	fs := flag.NewFlagSet("spec pin", flag.ContinueOnError)
	dir := fs.String("dir", "", "the emulator's folder")
	scopeFile := fs.String("scope", "", "the scope (default: scope.json in --dir)")
	var s specs.Source
	fs.StringVar(&s.Spec, "spec", "", "pin this specification; without it, those of the lock are derived again")
	fs.StringVar(&s.URL, "url", "", "an https address whose content does not change: of a commit or a tag, never of a branch")
	fs.StringVar(&s.SHA256, "sha256", "", "the hash that the file has to have, such as the plan's; with any other nothing is written")
	fs.StringVar(&s.Upstream, "upstream", "", "the address that moves with the newest version (default: worked out from --url)")
	fs.StringVar(&s.Version, "version", "", "the version, as the vendor names it")
	fs.StringVar(&s.Licence, "licence", "", "the licence's SPDX id")
	fs.StringVar(&s.LicenceSource, "licence-source", "", "the page that states the licence")
	fs.StringVar(&s.LicenceText, "licence-text", "", "the address of the licence's text, which goes with a copy (default: looked for at the root of a GitHub repo, at the same commit)")
	fs.BoolVar(&s.NotVendored, "no-vendor", false, "keep the subset out of the repo, for a plan with vendored: false; a licence that does not allow a copy does that by itself")
	if err := e.parse(fs, args, "dir"); err != nil {
		return err
	}
	var source *specs.Source
	if s != (specs.Source{}) {
		for name, value := range map[string]string{"spec": s.Spec, "url": s.URL, "version": s.Version, "licence": s.Licence} {
			if value == "" {
				return usagef("spec pin: --%s is required to pin a specification", name)
			}
		}
		source = &s
	}
	if *scopeFile == "" {
		*scopeFile = filepath.Join(*dir, contract.ScopeFile)
	}
	scope, err := readFile(*scopeFile, contract.ParseScope)
	if err != nil {
		return err
	}
	return disagreed(e.specTool(*dir).Pin(context.Background(), scope, source))
}

func runSpecFetch(e env, args []string) error {
	fs := flag.NewFlagSet("spec fetch", flag.ContinueOnError)
	dir := fs.String("dir", "", "the emulator's folder")
	if err := e.parse(fs, args, "dir"); err != nil {
		return err
	}
	return disagreed(e.specTool(*dir).Fetch(context.Background()))
}

func runSpecVerify(e env, args []string) error {
	fs := flag.NewFlagSet("spec verify", flag.ContinueOnError)
	dir := fs.String("dir", "", "the emulator's folder")
	upstream := fs.Bool("upstream", false, "download the pinned specifications and derive the files again")
	if err := e.parse(fs, args, "dir"); err != nil {
		return err
	}
	return disagreed(e.specTool(*dir).Verify(context.Background(), *upstream))
}

func readFile[T any](name string, parse func(string, []byte) (*T, error)) (*T, error) {
	data, err := files.Read(os.DirFS(filepath.Dir(name)), filepath.Base(name))
	if err != nil {
		return nil, err
	}
	return parse(name, data)
}

func (e env) print(v any) error {
	data, err := contract.JSON(v)
	if err == nil {
		_, err = e.stdout.Write(data)
	}
	return err
}

func runSpecLatest(e env, args []string) error {
	fs := flag.NewFlagSet("spec latest", flag.ContinueOnError)
	address := fs.String("url", "", "the address of a specification")
	if err := e.parse(fs, args, "url"); err != nil {
		return err
	}
	latest, err := e.specTool("").Download.Latest(context.Background(), *address)
	if err != nil {
		return err
	}
	return e.print(latest)
}

func runSpecDiff(e env, args []string) error {
	fs := flag.NewFlagSet("spec diff", flag.ContinueOnError)
	from := fs.String("from", "", "the older version: a spec.lock or an address")
	to := fs.String("to", "", "the newer version: a spec.lock or an address")
	id := fs.String("spec", "", "the specification's id, when a lock or the scope has several")
	scopeFile := fs.String("scope", "", "compare the operations of this scope.json in detail")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := e.parse(fs, args, "from", "to"); err != nil {
		return err
	}
	var ops []contract.ScopeOperation
	if *scopeFile != "" {
		scope, err := readFile(*scopeFile, contract.ParseScope)
		if err != nil {
			return err
		}
		if ops, err = operationsOf(scope, *id); err != nil {
			return err
		}
	}
	older, err := e.version(*from, *id)
	if err != nil {
		return err
	}
	newer, err := e.version(*to, *id)
	if err != nil {
		return err
	}
	diff, err := specs.Diff(older, newer, ops)
	if err != nil {
		return err
	}
	if *asJSON {
		err = e.print(diff)
	} else {
		e.describe(diff)
	}
	if err == nil && diff.Changed {
		return &exitError{code: exitGate}
	}
	return err
}

// operationsOf gives the operations of one specification. Without an id the scope has to have only one.
func operationsOf(scope *contract.Scope, id string) ([]contract.ScopeOperation, error) {
	var out []contract.ScopeOperation
	for _, op := range scope.Operations {
		if id != "" && op.Spec != id {
			continue
		}
		if len(out) > 0 && out[0].Spec != op.Spec {
			return nil, usagef("spec diff: the scope has operations of %s and %s: give --spec", out[0].Spec, op.Spec)
		}
		out = append(out, op)
	}
	return out, nil
}

func (e env) version(source, id string) (specs.Version, error) {
	download := e.specTool("").Download
	if strings.HasPrefix(source, "https://") {
		return download.At(context.Background(), source)
	}
	lock, err := readFile(source, contract.ParseLock)
	if err != nil {
		return specs.Version{}, err
	}
	if id == "" && len(lock.Specs) == 1 {
		id = lock.Specs[0].ID
	}
	spec, ok := lock.Spec(id)
	if !ok {
		return specs.Version{}, usagef("spec diff: %s has %d specifications and none is %q: give --spec", source, len(lock.Specs), id)
	}
	return download.Pinned(context.Background(), spec)
}

func (e env) describe(d *contract.SpecDiff) {
	for _, c := range d.Scoped {
		breaking := ""
		if c.Breaking {
			breaking = " (breaking)"
		}
		fmt.Fprintf(e.stdout, "%s: %s %s%s\n", c.Op, c.Change, c.At, breaking)
	}
	for _, op := range d.Added {
		fmt.Fprintf(e.stdout, "added: %s %s %s\n", op.ID, op.Method, op.Path)
	}
	for _, op := range d.Removed {
		fmt.Fprintf(e.stdout, "removed: %s %s %s\n", op.ID, op.Method, op.Path)
	}
}
