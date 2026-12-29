package specs

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// licence decides from the licence whether the subset may be committed. When it may, the text of the
// licence goes with it, and without one nothing is pinned.
func (t *Tool) licence(ctx context.Context, spec *contract.LockedSpec, source *Source) ([]byte, error) {
	id := spec.Licence.SPDX
	if page := spec.Licence.Source; page != "" {
		if _, err := t.Download.Get(ctx, page); err != nil {
			return nil, fmt.Errorf("the licence's page: %w", err)
		}
	} else {
		t.Note(fmt.Sprintf("%s: no --licence-source was given, so the lock does not say where the licence %s is stated", spec.ID, id))
	}
	why := ""
	switch {
	case !contract.MayVendor(id):
		why = "the licence " + id + " does not allow vendoring"
	case source.NotVendored:
		why = "the plan does not want it vendored"
	}
	if spec.Vendored = why == ""; !spec.Vendored {
		t.Note(fmt.Sprintf("%s: %s, so git ignores the subset and harness spec fetch builds it", spec.ID, why))
		return nil, nil
	}
	if id == contract.LicenceCCBY {
		spec.Licence.Attribution = fmt.Sprintf("A part of %s, version %s, under %s", spec.Source.URL, spec.Version, id)
	}
	address, text, err := t.findText(ctx, id, spec.Source.URL, source.LicenceText)
	if err != nil {
		return nil, err
	}
	spec.Licence.Text = &contract.LicenceText{URL: address, LockedFile: contract.LockedFile{Path: contract.LicencePath(spec.ID), SHA256: contract.Sum(text)}}
	return text, nil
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
	return "", nil, fmt.Errorf("no text of the licence %s was found, and it has to go with every copy: give its address with --licence-text", id)
}

// lockedText gets the text that a lock names, and refuses any other.
func (t *Tool) lockedText(ctx context.Context, spec contract.LockedSpec) ([]byte, error) {
	if spec.Licence.Text == nil {
		return nil, nil
	}
	text, err := t.Download.Get(ctx, spec.Licence.Text.URL)
	if err != nil {
		return nil, fmt.Errorf("the licence's text: %w", err)
	}
	if sum := contract.Sum(text); sum != spec.Licence.Text.SHA256 {
		return nil, mismatch("%s: has the SHA-256 %s now, and %s says %s", contract.ShowAddress(spec.Licence.Text.URL), sum, contract.LockFile, spec.Licence.Text.SHA256)
	}
	return text, nil
}
