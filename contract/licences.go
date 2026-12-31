package contract

import (
	"maps"
	"slices"
	"strings"
)

// LicenceTerms is what a licence asks for a part of a specification that a repo carries. The text of the licence goes with every
// one, so it is not said here.
type LicenceTerms struct {
	// Notice is whether the licence wants to be told who made the work, or that it was changed. Both are in spec/NOTICE.
	Notice bool
	// Statement is a sentence that the licence wants word for word.
	Statement string
	// NoticeFile is whether the licence wants what a file NOTICE of the work says to go along.
	NoticeFile bool
	// WholeRepo is whether the licence goes for whatever has the part inside, such as the emulator, and so for its repo.
	WholeRepo bool
}

// licences are those that let a repo carry a part of a specification, by their name in the list of SPDX. A licence gets here
// when its terms allow a changed copy for any use, and its text gets into phrases of the package specs.
var licences = map[string]LicenceTerms{
	// These ask for their text at most.
	"0BSD": {}, "Apache-2.0": {NoticeFile: true}, "BSD-2-Clause": {}, "BSD-3-Clause": {}, "BSL-1.0": {}, "CC0-1.0": {}, "ISC": {}, "MIT": {}, "MIT-0": {}, "PDDL-1.0": {}, "PostgreSQL": {}, "Unlicense": {},
	// These want a notice too.
	"CC-BY-3.0": {Notice: true}, "CC-BY-4.0": {Notice: true}, "ODC-By-1.0": {Notice: true}, "Zlib": {Notice: true},
	"OGL-UK-3.0": {Notice: true, Statement: "Contains public sector information licensed under the Open Government Licence v3.0."},
	// The part stays under these, and what is beside it does not come under them.
	"CC-BY-SA-3.0": {Notice: true}, "CC-BY-SA-4.0": {Notice: true}, "EPL-2.0": {Notice: true}, "MPL-2.0": {Notice: true},
	"LGPL-3.0-only": {Notice: true}, "LGPL-3.0-or-later": {Notice: true},
	// The emulator has the part inside, so its repo has to be under a licence that goes with these: AGPL-3.0, as CCF's are.
	"AGPL-3.0-only": {Notice: true, WholeRepo: true}, "AGPL-3.0-or-later": {Notice: true, WholeRepo: true},
	"GPL-3.0-only": {Notice: true, WholeRepo: true}, "GPL-3.0-or-later": {Notice: true, WholeRepo: true},
}

// MayVendor tells whether a licence lets a repo carry a part of the specification, and what it asks for that.
func MayVendor(spdx string) (LicenceTerms, bool) {
	terms, ok := licences[spdx]
	return terms, ok
}

// Licences are the names of all licences that let a repo carry a part of a specification.
func Licences() []string { return slices.Sorted(maps.Keys(licences)) }

// Attribution is what spec/NOTICE says of a part, and empty for a licence that wants none. noticeFile is the NOTICE of the work,
// and empty when it has none or the licence does not ask for it.
func (t LicenceTerms) Attribution(spec LockedSpec, noticeFile string) string {
	noticeFile = strings.Join(strings.Fields(noticeFile), " ") // the lock and spec/NOTICE have one line for each specification
	if !t.Notice && noticeFile == "" {
		return ""
	}
	return strings.TrimSpace("A part of " + spec.Source.Address() + ", version " + spec.Version + ", under " + spec.Licence.SPDX + ", whose text is in " + LicencePath(spec.ID) +
		". It was changed: only what the emulator needs was taken. " + t.Statement + noticeOf(noticeFile))
}

func noticeOf(file string) string {
	if file == "" {
		return ""
	}
	return "Its own NOTICE says: " + file
}
