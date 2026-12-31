package specs

import (
	"os"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// textOf is a text with all that a licence is known by, broken into lines somewhere.
func textOf(id string) string {
	return "Some Licence\n\n" + strings.ReplaceAll(strings.Join(phrases[id], ".\n\n * "), " the ", " the\n   ")
}

func TestTextOfALicence(t *testing.T) {
	ids := []string{"MIT", "ISC", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "CC0-1.0", "Unlicense", contract.LicenceCCBY, contract.LicenceAGPL}
	if len(ids) != len(phrases) {
		t.Errorf("%d licences have phrases, and %d are tried", len(phrases), len(ids))
	}
	for _, id := range ids {
		if !contract.MayVendor(id, "plugins/plugin-example/contract/api.yaml") {
			t.Errorf("%s does not let a copy be committed", id)
		}
		if got := contract.MayVendor(id, "https://example.com/api.yaml"); got == (id == contract.LicenceAGPL) {
			t.Errorf("%s lets a copy of a vendor's own file be committed: %v", id, got)
		}
		whole := textOf(id)
		for _, other := range ids {
			if got := isTextOf(other, []byte(whole)); got != (id == other) {
				t.Errorf("the text of %s is that of %s: %v", id, other, got)
			}
		}
		for name, text := range map[string]string{
			"a web page": "<html>" + whole, "its first words": whole[:len(whole)/2], "with the Commons Clause": "\"Commons Clause\" License Condition v1.0\n" + whole,
			"with an advertising clause": whole + "\nAll advertising materials mentioning features or use", "nothing": "",
		} {
			if isTextOf(id, []byte(text)) {
				t.Errorf("%s, %s, is taken for the text", id, name)
			}
		}
	}
	if agpl, err := os.ReadFile("../LICENSE"); err != nil || !isTextOf(contract.LicenceAGPL, agpl) {
		t.Errorf("the licence of this repo is not taken for the AGPL: %v", err)
	}
	const notice = "Licensed under the Apache License, Version 2.0 (the \"License\"); you may not use this file except in compliance with the License. You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0"
	if isTextOf("Apache-2.0", []byte(notice)) {
		t.Error("the short notice is taken for the licence")
	}
	if isTextOf("proprietary", []byte(textOf("MIT"))) {
		t.Error("a licence that is not on the list has a text")
	}
}
