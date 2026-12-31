package specs

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// NoLicenceTextError is a specification that may be vendored, and whose licence nobody has.
type NoLicenceTextError struct{ Spec, Licence string }

func (e *NoLicenceTextError) Error() string {
	return fmt.Sprintf("no text of the licence %s was found, and it has to go with every copy: give its address, or its path, with --licence-text", e.Licence)
}

// licence decides from the licence whether the subset may be committed. When it may, the text of the
// licence goes with it, and without one nothing is pinned.
func (t *Tool) licence(ctx context.Context, spec *contract.LockedSpec, source *Source) ([]byte, error) {
	id := spec.Licence.SPDX
	if page := spec.Licence.Source; page != "" {
		if _, err := t.Download.Get(ctx, page); err != nil {
			return nil, fmt.Errorf("the licence's page: %w", err)
		}
	} else {
		t.Note(fmt.Sprintf("%s: the lock does not say where the licence %s is stated: harness spec pin adds it with --licence-source", spec.ID, id))
	}
	why := ""
	terms, mayVendor := contract.MayVendor(id)
	switch {
	case !mayVendor:
		why = "the licence " + id + " is none that the harness knows to allow a copy (docs/spec.md, Licences, has them, and says how one is added)"
	case source.NotVendored:
		why = "the plan does not want it vendored"
	}
	if spec.Vendored = why == ""; !spec.Vendored {
		t.Note(fmt.Sprintf("%s: %s, so git ignores the subset and harness spec fetch builds it", spec.ID, why))
		if file := spec.Source.File; file != "" {
			t.Note(fmt.Sprintf("%s: %s is a file of the plan's repo. Whoever has only this one, such as its CI, cannot build the subset: harness spec fetch needs --source-root with a checkout of the other", spec.ID, file))
		}
		return nil, nil
	}
	notice := ""
	if terms.NoticeFile {
		var err error
		if notice, err = t.noticeFile(ctx, spec.Source.Address()); err != nil {
			return nil, err
		}
	}
	spec.Licence.Attribution = terms.Attribution(*spec, notice)
	if terms.WholeRepo {
		t.Note(fmt.Sprintf("%s: the emulator has the subset inside, and %s goes for the whole of it: the repo has to be under a licence that goes with it, such as AGPL-3.0", spec.ID, id))
	}
	address, text, err := t.findText(ctx, id, spec.Source.Address(), source.LicenceText)
	if missing, ok := errors.AsType[*NoLicenceTextError](err); ok {
		missing.Spec = spec.ID
	}
	if err != nil {
		return nil, err
	}
	from, file := contract.SourceOf(address)
	spec.Licence.Text = &contract.LicenceText{URL: from, File: file, LockedFile: contract.LockedFile{Path: contract.LicencePath(spec.ID), SHA256: contract.Sum(text)}}
	return text, nil
}

// noticeFile gets the NOTICE at the root of a repo on GitHub, at the commit of the specification; empty when there is none.
func (t *Tool) noticeFile(ctx context.Context, specURL string) (string, error) {
	f, ok := parseGitHub(specURL)
	if !ok {
		return "", nil
	}
	for _, name := range []string{"NOTICE", "NOTICE.txt", "NOTICE.md"} {
		f.path = name
		text, err := t.Download.Get(ctx, f.at(f.ref))
		if e, ok := errors.AsType[*UnreachableError](err); ok && e.Status == http.StatusNotFound {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("the NOTICE of the repo, which has to go with a copy: %w", err)
		}
		return string(text), nil
	}
	return "", nil
}

// licenceNames are the files at the root of a repo that can hold its licence.
var licenceNames = []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "LICENCE.md", "LICENCE.txt", "COPYING"}

// findText gets the text of a licence: from the address that was given, or, for a file on GitHub, from
// the root of its repo at the same commit.
func (t *Tool) findText(ctx context.Context, id, specURL, textURL string) (address string, text []byte, err error) {
	if textURL != "" {
		if err := t.Download.notABranch(ctx, textURL); err != nil { // its hash is in the lock too
			return "", nil, fmt.Errorf("the licence's text: %w", err)
		}
		if text, err = t.Download.Get(ctx, textURL); err != nil {
			return "", nil, fmt.Errorf("the licence's text: %w", err)
		}
		if !isTextOf(id, text) {
			return "", nil, fmt.Errorf("%s does not hold the text of %s", contract.ShowAddress(textURL), id)
		}
		return textURL, text, nil
	}
	if f, ok := parseGitHub(specURL); ok {
		for _, name := range licenceNames {
			f.path = name
			address = f.at(f.ref)
			text, err = t.Download.Get(ctx, address)
			if e, ok := errors.AsType[*UnreachableError](err); ok && e.Status == http.StatusNotFound {
				continue
			}
			if err != nil {
				return "", nil, fmt.Errorf("the licence's text: %w", err)
			}
			if isTextOf(id, text) {
				return address, text, nil
			}
		}
	}
	return "", nil, &NoLicenceTextError{Licence: id}
}

// lockedText gets the text that a lock names, and refuses any other.
func (t *Tool) lockedText(ctx context.Context, spec contract.LockedSpec) ([]byte, error) {
	if spec.Licence.Text == nil {
		return nil, nil
	}
	text, err := t.Download.Get(ctx, spec.Licence.Text.Address())
	if err != nil {
		return nil, fmt.Errorf("the licence's text: %w", err)
	}
	if sum := contract.Sum(text); sum != spec.Licence.Text.SHA256 {
		return nil, mismatch("%s: has the SHA-256 %s now, and %s says %s", contract.ShowAddress(spec.Licence.Text.Address()), sum, contract.LockFile, spec.Licence.Text.SHA256)
	}
	return text, nil
}
