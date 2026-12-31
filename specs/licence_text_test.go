package specs

import (
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// textOf is a text with all that a licence is known by, broken into lines somewhere.
func textOf(id string) string {
	return "Some Licence\n\n" + strings.ReplaceAll(strings.Join(phrases[id], ".\n\n * "), " the ", " the\n   ")
}

func TestTextOfALicence(t *testing.T) {
	ids := contract.Licences()
	if with := slices.Sorted(maps.Keys(phrases)); !slices.Equal(ids, with) {
		t.Errorf("these have phrases: %v, and these let a copy be committed: %v", with, ids)
	}
	docs, err := os.ReadFile("../docs/spec.md")
	if err != nil {
		t.Fatal(err)
	}
	// Whether later versions of a licence go too is not in its text.
	version := func(id string) string { return strings.TrimSuffix(strings.TrimSuffix(id, "-only"), "-or-later") }
	for _, id := range ids {
		if !strings.Contains(string(docs), "`"+id+"`") {
			t.Errorf("docs/spec.md does not have %s", id)
		}
		whole := textOf(id)
		for _, other := range ids {
			if got := isTextOf(other, []byte(whole)); got != (version(id) == version(other)) {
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
	if agpl, err := os.ReadFile("../LICENSE"); err != nil || !isTextOf("AGPL-3.0-only", agpl) {
		t.Errorf("the licence of this repo is not taken for the AGPL: %v", err)
	}
	const notice = "Licensed under the Apache License, Version 2.0 (the \"License\"); you may not use this file except in compliance with the License. You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0"
	if isTextOf("Apache-2.0", []byte(notice)) {
		t.Error("the short notice is taken for the licence")
	}
	if isTextOf("LGPL-3.0-only", []byte("GNU Lesser General Public License\nVersion 3, 29 June 2007\n6. Revised Versions of the GNU Lesser General Public License.")) {
		t.Error("the LGPL is taken without the GPL that it is made of")
	}
	if isTextOf("proprietary", []byte(textOf("MIT"))) {
		t.Error("a licence that is not on the list has a text")
	}
}
