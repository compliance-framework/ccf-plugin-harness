package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

// specTool works on an emulator's folder. root is where the paths of sources that are files begin.
func (e env) specTool(dir, root string) *specs.Tool {
	return &specs.Tool{Dir: dir, Download: &specs.Downloader{Transport: e.transport, Root: root},
		Note: func(text string) { fmt.Fprintln(e.stderr, "harness: note:", text) }}
}

// disagreed gives files that do not agree the exit code of a failed check.
func disagreed(err error) error {
	if _, ok := errors.AsType[*contract.MismatchError](err); ok {
		return &exitError{code: exitGate, err: err}
	}
	return err
}

func sourceRoot(fs *flag.FlagSet) *string {
	return fs.String("source-root", "", "for a specification that is a file: the root of the repo that has it, which is the one of the plan")
}

func runSpecPin(e env, args []string) error {
	fs := flag.NewFlagSet("spec pin", flag.ContinueOnError)
	dir := fs.String("dir", "", "the emulator's folder")
	scopeFile := fs.String("scope", "", "the scope (default: scope.json in --dir)")
	var s specs.Source
	fs.StringVar(&s.Spec, "spec", "", "pin this specification; without it, those of the lock are derived again")
	fs.StringVar(&s.URL, "url", "", "an https address whose content does not change: of a commit or a tag, never of a branch; or the path of a file below --source-root")
	fs.StringVar(&s.SHA256, "sha256", "", "the hash that the file has to have, such as the plan's; with any other nothing is written")
	fs.StringVar(&s.Upstream, "upstream", "", "the address that moves with the newest version (default: worked out from --url)")
	fs.StringVar(&s.Version, "version", "", "the version, as the vendor names it")
	fs.StringVar(&s.Licence, "licence", "", "the licence's SPDX id")
	fs.StringVar(&s.LicenceSource, "licence-source", "", "the page that states the licence")
	fs.StringVar(&s.LicenceText, "licence-text", "", "the address or the path of the licence's text, which goes with a copy (default: looked for at the root of a GitHub repo, at the same commit)")
	fs.BoolVar(&s.NotVendored, "no-vendor", false, "keep the subset out of the repo, for a plan with vendored: false; a licence that does not allow a copy does that by itself")
	manifest := fs.String("manifest", "", "the plugin's scope.yaml: pin what it says of each specification of the scope, or of the one of --spec; the files of the plan's repo are found by themselves")
	root := sourceRoot(fs)
	if err := e.parse(fs, args, "dir"); err != nil {
		return err
	}
	if *scopeFile == "" {
		*scopeFile = filepath.Join(*dir, contract.ScopeFile)
	}
	if *manifest != "" {
		if s != (specs.Source{Spec: s.Spec, LicenceText: s.LicenceText, LicenceSource: s.LicenceSource}) || s.Spec == "" && s.LicenceText+s.LicenceSource != "" {
			return usagef("spec pin: with --manifest the plan has the address, the version, the hash and the licence. --licence-text and --licence-source go with it, for the one of --spec")
		}
		return e.pinByPlan(*dir, *scopeFile, *manifest, cmp.Or(*root, specs.RootOf(*manifest)), s)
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
	scope, err := readFile(*scopeFile, contract.ParseScope)
	if err != nil {
		return err
	}
	return disagreed(e.specTool(*dir, *root).Pin(context.Background(), scope, source))
}

// pinByPlan pins the specifications of a scope as the plan has them. What a plan does not have stays as the lock has it: the
// page and the text of the same licence, and for the same address where the newest version is.
func (e env) pinByPlan(dir, scopeFile, manifest, root string, given specs.Source) error {
	plan, err := readPlan(manifest, strings.Repeat("0", 40)) // nothing here looks at the commit
	if err != nil {
		return err
	}
	scope, err := readFile(scopeFile, contract.ParseScope)
	if err != nil {
		return err
	}
	lock, err := readFile(filepath.Join(dir, contract.LockFile), contract.ParseLock)
	if errors.Is(err, os.ErrNotExist) {
		lock, err = &contract.Lock{}, nil
	}
	if err != nil {
		return err
	}
	found := false
	for _, spec := range usedSpecs(plan, scope) {
		if given.Spec != "" && given.Spec != spec.ID {
			continue
		}
		found = true
		source := specs.Source{Spec: spec.ID, URL: spec.URL, SHA256: spec.SHA256, Version: spec.Version, Licence: spec.Licence, LicenceText: given.LicenceText, LicenceSource: given.LicenceSource, NotVendored: !spec.Vendored}
		old, locked := lock.Spec(spec.ID)
		if locked && old.Source.Address() == spec.URL { // a plan does not have this address either
			source.Upstream = old.Source.Upstream
		}
		if locked && old.Licence.SPDX == spec.Licence {
			source.LicenceSource = cmp.Or(source.LicenceSource, old.Licence.Source)
			if old.Licence.Text != nil {
				source.LicenceText = cmp.Or(source.LicenceText, old.Licence.Text.Address())
			}
		}
		if err := e.specTool(dir, root).Pin(e.context(), scope, &source); err != nil {
			return disagreed(err)
		}
		if now, err := readFile(filepath.Join(dir, contract.LockFile), contract.ParseLock); err != nil {
			return err
		} else if is, _ := now.Spec(spec.ID); locked && old.Source.Upstream != "" && is.Source.Upstream != old.Source.Upstream {
			fmt.Fprintf(e.stderr, "harness: note: %s: the address of the newest version was %s and is %s now, worked out from the plan's: --upstream without --manifest sets another\n", spec.ID, contract.ShowAddress(old.Source.Upstream), contract.ShowAddress(is.Source.Upstream))
		}
	}
	if !found {
		return usagef("spec pin: the plan has no specification %s that the scope uses", given.Spec)
	}
	return nil
}

func runSpecFetch(e env, args []string) error {
	fs := flag.NewFlagSet("spec fetch", flag.ContinueOnError)
	dir := fs.String("dir", "", "the emulator's folder")
	root := sourceRoot(fs)
	if err := e.parse(fs, args, "dir"); err != nil {
		return err
	}
	return disagreed(e.specTool(*dir, *root).Fetch(context.Background()))
}

func runSpecVerify(e env, args []string) error {
	fs := flag.NewFlagSet("spec verify", flag.ContinueOnError)
	dir := fs.String("dir", "", "the emulator's folder")
	upstream := fs.Bool("upstream", false, "download the pinned specifications and derive the files again")
	root := sourceRoot(fs)
	if err := e.parse(fs, args, "dir"); err != nil {
		return err
	}
	return disagreed(e.specTool(*dir, *root).Verify(context.Background(), *upstream))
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
	latest, err := e.specTool("", "").Download.Latest(context.Background(), *address)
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
	scopeFile := fs.String("scope", "", "compare only the operations of this scope.json; without it, or when it has none of the specification, every operation that both versions have")
	asJSON := fs.Bool("json", false, "print JSON")
	root := sourceRoot(fs)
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
	older, err := e.version(*from, *id, *root)
	if err != nil {
		return err
	}
	newer, err := e.version(*to, *id, *root)
	if err != nil {
		return err
	}
	diff, err := specs.Diff(older, newer, ops)
	if err != nil {
		return err
	}
	if *scopeFile != "" && len(ops) == 0 { // it has only what is built yet
		diff.Notes = append(diff.Notes, "the scope has no operation of this specification, so all that both versions have were compared")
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

func (e env) version(source, id, root string) (specs.Version, error) {
	download := e.specTool("", root).Download
	if strings.HasPrefix(source, "https://") {
		return download.At(context.Background(), source)
	}
	if _, err := os.Lstat(source); err != nil && looksLikeAddress(source) {
		return specs.Version{}, usagef("spec diff: --from and --to are a spec.lock or an address, which begins with https://, and one of them is neither")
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
	if d.Compared == contract.ComparedAll {
		fmt.Fprintln(e.stdout, "compared: every operation that both versions have")
	} else {
		fmt.Fprintln(e.stdout, "compared: the operations of the scope, and no others")
	}
	for _, c := range slices.Concat(d.Scoped, d.Unscoped) {
		breaking := ""
		if c.Breaking {
			breaking = " (breaking)"
		}
		fmt.Fprintf(e.stdout, "%s: %s %s%s\n", c.Op, c.Change, c.At, breaking)
	}
	for _, op := range d.Added {
		fmt.Fprintln(e.stdout, strings.TrimRight(fmt.Sprintf("added: %s %s %s", op.ID, op.Method, op.Path), " ")) // GraphQL has neither
	}
	for _, op := range d.Removed {
		fmt.Fprintln(e.stdout, strings.TrimRight(fmt.Sprintf("removed: %s %s %s", op.ID, op.Method, op.Path), " "))
	}
	for _, note := range d.Notes {
		fmt.Fprintln(e.stdout, "note:", note)
	}
}
