package specs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
)

// Tool works on the specifications of one emulator's folder.
type Tool struct {
	Dir      string
	Download *Downloader
	Note     func(string) // what a person should know and nothing fails on
}

// Source is a specification to pin, as the plugin's plan has it.
type Source struct {
	Spec, URL, Version, Licence string
	SHA256                      string // that the file has to have; empty: any
	Upstream                    string // empty: worked out from URL
	LicenceSource               string // the licence's page, when it is known
	LicenceText                 string // the address of its text; empty: looked for beside the specification
	NotVendored                 bool   // the plan keeps the subset out of the repo, also when the licence would allow it
}

// MismatchError says which files do not agree.
type MismatchError = contract.MismatchError

func mismatch(format string, args ...any) error {
	return &MismatchError{Problems: []string{fmt.Sprintf(format, args...)}}
}

// Pin writes the subset, the index and the lock again, together: of the source's specification, or of
// every one in the lock when source is nil. A specification that the scope no longer uses goes.
func (t *Tool) Pin(ctx context.Context, scope *contract.Scope, source *Source) error {
	lock, err := load(t.Dir, contract.LockFile, contract.ParseLock)
	if errors.Is(err, fs.ErrNotExist) {
		lock, err = &contract.Lock{APIVersion: "harness.ccf.dev/v1alpha1", Kind: "SpecLock", Specs: []contract.LockedSpec{}}, nil
	}
	if err != nil {
		return err
	}
	known := lock.Specs
	if source != nil { // it can have another format from now on
		known = slices.DeleteFunc(slices.Clone(known), func(s contract.LockedSpec) bool { return s.ID == source.Spec })
		if isProto(source.URL) {
			known = append(known, contract.LockedSpec{ID: source.Spec, Format: contract.FormatProtobuf})
		}
	}
	config, err := t.config(known)
	if err != nil {
		return err
	}
	wanted := map[string][]contract.ScopeOperation{}
	for _, op := range scope.Operations {
		wanted[op.Spec] = append(wanted[op.Spec], op)
	}
	if source != nil && wanted[source.Spec] == nil {
		return fmt.Errorf("the scope has no operation of the specification %s", source.Spec)
	}
	written, dropped, specs := map[string][]byte{}, map[string]bool{}, []contract.LockedSpec{}
	for _, id := range slices.Sorted(maps.Keys(wanted)) {
		old, locked := lock.Spec(id)
		switch {
		case source != nil && source.Spec == id:
		case source != nil && locked:
			specs = append(specs, old)
			continue
		case source != nil:
			continue // it is pinned next
		case !locked:
			return fmt.Errorf("the specification %s is not pinned yet: give --spec %s, --url, --version and --licence", id, id)
		}
		address := old.Source.Address()
		if source != nil {
			address = source.URL
		}
		envelope, ok := config.Envelope(id)
		if !isProto(address) && !ok && !config.ErrorEnvelopes[id].None {
			return fmt.Errorf("%s has no error envelope for %s: name its schema and template, or say none: true", contract.ConfigFile, id)
		}
		spec, derived, err := t.pin(ctx, id, old, source, wanted[id], envelope.Schema)
		if err != nil {
			return err
		}
		if err := config.ErrorEnvelopes[id].Fits(spec.Format); err != nil {
			return fmt.Errorf("%s: errorEnvelopes.%s: %w", contract.ConfigFile, id, err)
		}
		specs = append(specs, spec)
		written[spec.Index.Path] = derived.Index
		if locked && old.Vendored && !spec.Vendored { // git goes on with a file that it knows, whatever it is told to ignore
			dropped[old.Subset.Path] = true
			file := filepath.ToSlash(filepath.Join(t.Dir, old.Subset.Path))
			t.Note(fmt.Sprintf("%s: %s was in the repo and is taken away. Run git rm --cached %s before harness spec fetch builds it again, or git goes on with it", id, file, file))
		} else {
			written[spec.Subset.Path] = derived.Subset
		}
		if spec.Licence.Text != nil {
			written[spec.Licence.Text.Path] = derived.Licence
		}
	}
	if err := config.Check(contract.ConfigFile, formatsOf(specs)); err != nil {
		return err
	}
	return t.write(lock.Specs, specs, written, dropped)
}

// config reads harness.yaml. What depends on the format of a specification that is not in the lock yet is left open.
func (t *Tool) config(known []contract.LockedSpec) (*contract.Config, error) {
	return load(t.Dir, contract.ConfigFile, func(name string, data []byte) (*contract.Config, error) {
		return contract.ParseConfigOf(name, data, formatsOf(known))
	})
}

func formatsOf(specs []contract.LockedSpec) contract.FormatOf {
	return func(id string) string {
		i := slices.IndexFunc(specs, func(s contract.LockedSpec) bool { return s.ID == id })
		if i < 0 {
			return ""
		}
		return specs[i].Format
	}
}

// pin downloads one specification and derives its files. source is nil for one that stays as the lock
// has it.
func (t *Tool) pin(ctx context.Context, id string, old contract.LockedSpec, source *Source, ops []contract.ScopeOperation, envelope string) (contract.LockedSpec, *Derived, error) {
	spec := old
	if source != nil {
		spec = contract.LockedSpec{ID: id, Version: source.Version,
			Source:  contract.SpecSource{Upstream: source.Upstream, Revision: revisionOf(source.URL)},
			Licence: contract.Licence{SPDX: source.Licence, Source: source.LicenceSource}}
		if spec.Source.URL, spec.Source.File = contract.SourceOf(source.URL); spec.Source.File != "" {
			spec.Source.Upstream = ""
		} else if spec.Source.Upstream == "" {
			spec.Source.Upstream = upstreamOf(source.URL)
		}
		if err := t.Download.notABranch(ctx, source.URL); err != nil {
			return spec, nil, err
		}
		if err := contract.CheckAddress(spec.Source.Upstream); err != nil {
			return spec, nil, fmt.Errorf("%s: %w", contract.ShowAddress(spec.Source.Upstream), err)
		}
	}
	data, err := t.Download.Spec(ctx, spec.Source.Address())
	if err != nil {
		return spec, nil, err
	}
	sum := contract.Sum(data)
	if source == nil && sum != old.Source.SHA256 {
		return spec, nil, mismatch("%s: has the SHA-256 %s now, and %s says %s", contract.ShowAddress(spec.Source.Address()), sum, contract.LockFile, old.Source.SHA256)
	}
	if source != nil && source.SHA256 != "" && !strings.EqualFold(sum, source.SHA256) {
		return spec, nil, mismatch("%s: has the SHA-256 %s, and %s was asked for", contract.ShowAddress(spec.Source.Address()), sum, source.SHA256)
	}
	spec.Source.SHA256, spec.Source.Bytes = sum, int64(len(data))
	derived, err := Derive(data, ops, envelope)
	if err != nil {
		return spec, nil, fmt.Errorf("%s: %w", contract.ShowAddress(spec.Source.Address()), err)
	}
	spec.Format, spec.Transforms, spec.UncheckedPatterns = derived.Format, derived.Transforms, derived.UncheckedPatterns
	if n := len(derived.ListsOfAnything); n > 0 {
		t.Note(fmt.Sprintf("%s: lists of the specification that do not say what is in them: %d, such as %s. Anything is taken there", id, n, derived.ListsOfAnything[0]))
	}
	spec.Subset = contract.LockedFile{Path: contract.SubsetPath(id, derived.Format), SHA256: contract.Sum(derived.Subset)}
	spec.Index = contract.LockedFile{Path: contract.IndexPath(id), SHA256: contract.Sum(derived.Index)}
	if source != nil {
		derived.Licence, err = t.licence(ctx, &spec, source)
		if _, isGitHub := parseGitHub(spec.Source.URL); err == nil && spec.Source.URL != "" && spec.Source.Revision == "" && !isGitHub {
			t.Note(moves(spec))
		}
		if err == nil && spec.Vendored && spec.Format == contract.FormatProtobuf {
			if text := unlicensed(spec, derived.Subset); text != "" {
				t.Note(text)
			}
		}
	} else {
		derived.Licence, err = t.lockedText(ctx, old)
	}
	if err != nil {
		return spec, nil, err
	}
	return spec, derived, nil
}

// moves warns of an address that says nothing of a version: the vendor can put the next one there.
func moves(spec contract.LockedSpec) string {
	out := fmt.Sprintf("%s: nothing in %s says that its content stays as it is. ", spec.ID, contract.ShowAddress(spec.Source.URL))
	if spec.Vendored {
		return out + "When the vendor publishes another version there, spec verify --upstream fails; the subset is in the repo, so everything else goes on"
	}
	out += "When the vendor publishes another version there, spec fetch fails for whoever has not built the subset yet, such as a CI"
	if contract.MayVendor(spec.Licence.SPDX, spec.Source.Address()) {
		out += fmt.Sprintf(". The licence %s allows it to be in the repo: vendored: true in the plan prevents that", spec.Licence.SPDX)
	}
	return out
}

const (
	noticeFile = "spec/NOTICE"
	ignoreFile = "spec/.gitignore"
)

// beside gives the texts of the notice and of the ignore file, which follow from the lock.
func beside(specs []contract.LockedSpec) map[string]string {
	var notice, ignore strings.Builder
	for _, s := range specs {
		if s.Licence.Attribution != "" {
			fmt.Fprintf(&notice, "%s: %s\n", s.Subset.Path, s.Licence.Attribution)
		}
		if !s.Vendored {
			fmt.Fprintf(&ignore, "/%s\n", strings.TrimPrefix(s.Subset.Path, "spec/"))
		}
	}
	return map[string]string{noticeFile: notice.String(), ignoreFile: ignore.String()}
}

// write puts the files in place, the lock last, and takes away those that no specification has any more, and
// the dropped ones. A file is its own when the old lock has it, or when nothing in it changes. At any other it writes
// nothing.
func (t *Tool) write(old, specs []contract.LockedSpec, written map[string][]byte, dropped map[string]bool) error {
	keep, had, own := map[string]bool{}, beside(old), map[string]bool{}
	for _, s := range old {
		own[s.Subset.Path], own[s.Index.Path] = true, true
		if s.Licence.Text != nil {
			own[s.Licence.Text.Path] = true
		}
	}
	for _, s := range specs {
		keep[s.Subset.Path], keep[s.Index.Path] = !dropped[s.Subset.Path], true
		if s.Licence.Text != nil {
			keep[s.Licence.Text.Path] = true
		}
	}
	for name, text := range beside(specs) {
		if text != "" {
			keep[name], written[name] = true, []byte(text)
		}
	}
	lock, err := contract.YAML(contract.Lock{APIVersion: "harness.ccf.dev/v1alpha1", Kind: "SpecLock", Specs: specs})
	if err != nil {
		return err
	}
	if _, err := contract.ParseLock(contract.LockFile, lock); err != nil { // a flag that is not valid
		return err
	}
	for name, text := range had {
		have, err := files.Read(os.DirFS(t.Dir), name)
		own[name] = err == nil && text != "" && string(have) == text
		if err == nil && text != "" && !own[name] { // somebody wrote into it, and a line of the last pin can be wrong now
			return foreign(&files.ForeignError{File: filepath.Join(t.Dir, name)})
		}
	}
	list := []files.Own{}
	for _, name := range slices.Sorted(maps.Keys(written)) {
		list = append(list, files.Own{Name: name, Data: written[name], Perm: 0o644, Known: func(have []byte) bool { return own[name] || bytes.Equal(have, written[name]) }})
	}
	if err := files.Replace(t.Dir, list...); err != nil {
		return foreign(err)
	}
	for _, name := range slices.Sorted(maps.Keys(own)) {
		if own[name] && !keep[name] {
			if err := files.Remove(t.Dir, name); err != nil {
				return err
			}
		}
	}
	return files.Write(t.Dir, contract.LockFile, append([]byte("# Written by harness spec pin. Do not edit.\n"), lock...), 0o644)
}

func foreign(err error) error {
	if _, ok := errors.AsType[*files.ForeignError](err); ok {
		return fmt.Errorf("%w. %s does not have it as it is. Nothing was written: move the file away, and pin again", err, contract.LockFile)
	}
	return err
}

func load[T any](dir, name string, parse func(string, []byte) (*T, error)) (*T, error) {
	data, err := files.Read(os.DirFS(dir), name)
	if err != nil {
		return nil, err
	}
	return parse(name, data)
}
