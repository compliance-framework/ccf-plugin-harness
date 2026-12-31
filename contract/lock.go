package contract

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/internal/shape"
)

// The formats of a specification.
const (
	FormatOpenAPI  = "openapi"
	FormatGraphQL  = "graphql"
	FormatProtobuf = "protobuf" // .proto files, whose services speak gRPC, and REST where google.api.http says so
)

// Lock is emulator/spec.lock. Only `harness spec pin` writes it.
type Lock struct {
	APIVersion string       `json:"apiVersion" enum:"harness.ccf.dev/v1alpha1" doc:"The version of the format"`
	Kind       string       `json:"kind" enum:"SpecLock" doc:"What the file is"`
	Specs      []LockedSpec `json:"specs" doc:"The pinned specifications, one for each API of the vendor"`
}

// LockedSpec is one pinned specification.
type LockedSpec struct {
	ID                string     `json:"id" rule:"slug" doc:"How scope.json and harness.yaml name it. Its files are spec/<id>.*"`
	Format            string     `json:"format" enum:"openapi|graphql|protobuf" doc:"What the file is written in"`
	Version           string     `json:"version" rule:"text" doc:"As the vendor names it"`
	Source            SpecSource `json:"source" doc:"Where the full file is from"`
	Licence           Licence    `json:"licence" doc:"What lets its subset be committed, or forbids it"`
	Vendored          bool       `json:"vendored" doc:"false: the licence or the plan does not let the subset be committed, and harness spec fetch builds it again"`
	Subset            LockedFile `json:"subset" doc:"The scoped operations and what they reach"`
	Index             LockedFile `json:"index" doc:"Every operation of the full specification"`
	Transforms        []string   `json:"transforms" list:"unique" enum:"graphql-strip-deprecated" doc:"What was changed in the file before the subset was taken. graphql-strip-deprecated: @deprecated is left out, because vendors put it where GraphQL forbids it"`
	UncheckedPatterns []string   `json:"uncheckedPatterns" list:"unique" doc:"JSON pointers in the subset of the patterns that Go cannot compile, which nothing checks"`
}

// SpecSource says where a specification is from: an address, or a file of the repo that the plan is in.
type SpecSource struct {
	URL      string `json:"url,omitempty" rule:"url" doc:"An address whose content does not change"`
	File     string `json:"file,omitempty" rule:"file" doc:"A path from the root of the repo that the plan is in. Whoever has not got that repo has the subset only when it is vendored"`
	Upstream string `json:"upstream,omitempty" rule:"url" doc:"The address that moves with the vendor's newest version; a file has none"`
	Revision string `json:"revision" doc:"The commit in the URL; empty when the vendor has no immutable address"`
	SHA256   string `json:"sha256" rule:"sha256" doc:"Of the full file"`
	Bytes    int64  `json:"bytes" min:"1" doc:"The size of the full file"`
}

// SourceOf tells an address from a file.
func SourceOf(source string) (url, file string) {
	if IsFile(source) {
		return "", source
	}
	return source, ""
}

// IsFile tells whether a source is a path and no address.
func IsFile(source string) bool { return source != "" && !strings.Contains(source, ":") }

// Address is the one of the two that there is.
func (s SpecSource) Address() string { return s.URL + s.File }

// Address is where the text of the licence is from.
func (t LicenceText) Address() string { return t.URL + t.File }

// Licence is a specification's licence, as whoever pinned it stated it.
type Licence struct {
	SPDX        string       `json:"spdx" rule:"text" doc:"Its name in the list of SPDX, such as MIT"`
	Source      string       `json:"source" doc:"The licence's page; empty when it was not given"`
	Attribution string       `json:"attribution" doc:"Who made the specification, for a licence that asks for it"`
	Text        *LicenceText `json:"text,omitempty" doc:"The licence itself, which stays with every copy. There is one when the subset is vendored"`
}

// LicenceText is the text of a licence, beside the lock.
type LicenceText struct {
	URL  string `json:"url,omitempty" rule:"url" doc:"Where the text was downloaded"`
	File string `json:"file,omitempty" rule:"file" doc:"As for a source"`
	LockedFile
}

// LockedFile is a file beside the lock.
type LockedFile struct {
	Path   string `json:"path" doc:"Relative to the folder of spec.lock"`
	SHA256 string `json:"sha256" rule:"sha256" doc:"Of the file. harness spec verify compares it"`
}

// ParseLock reads a spec.lock.
func ParseLock(name string, data []byte) (*Lock, error) { return parse[Lock](name, data) }

// LicenceCCBY is the one licence that asks for an attribution.
const LicenceCCBY = "CC-BY-4.0"

// LicenceAGPL is that of CCF's own repos.
const LicenceAGPL = "AGPL-3.0-only"

// MayVendor tells whether a licence lets a repo carry a part of the specification from this address or path. One under the
// AGPL has to be a file, which somebody wrote for the plan: a vendor's would put its conditions on a repo with another licence.
func MayVendor(spdx, source string) bool {
	return spdx == LicenceAGPL && IsFile(source) ||
		slices.Contains([]string{"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "CC0-1.0", "Unlicense", LicenceCCBY}, spdx)
}

// SubsetPath, LicencePath and IndexPath are where a specification's files are. They follow from its id, so a lock
// cannot point anywhere else.
func SubsetPath(id, format string) string {
	switch format {
	case FormatGraphQL:
		return "spec/" + id + ".graphql"
	case FormatProtobuf:
		return "spec/" + id + ".proto.txt" // no .proto, because it holds several files, and tools would read it
	}
	return "spec/" + id + ".json"
}

// LicencePath is where the text of a specification's licence is.
func LicencePath(id string) string { return "spec/" + id + ".licence.txt" }

// IndexPath is the path of a specification's index.
func IndexPath(id string) string { return "spec/" + id + ".index.json" }

func (l *Lock) check() []Problem {
	var p problems
	seen := map[string]bool{}
	for i, s := range l.Specs {
		at := indexed("specs", i)
		if seen[s.ID] {
			p.add(at+".id", "%s is there twice", s.ID)
		}
		seen[s.ID] = true
		if r := s.Source.Revision; r != "" && !shape.Accepts("commit", r) {
			p.add(at+".source.revision", "must be empty or a commit of 40 hex digits")
		}
		if u := s.Licence.Source; u != "" && !shape.Accepts("url", u) {
			p.add(at+".licence.source", "must be empty or an https URL")
		}
		if (s.Source.URL == "") == (s.Source.File == "") {
			p.add(at+".source", "must have a url or a file, and not both")
		}
		if (s.Source.Upstream == "") != (s.Source.File != "") {
			p.add(at+".source.upstream", "must be there for a url, and not for a file")
		}
		if text := s.Licence.Text; text != nil && (text.URL == "") == (text.File == "") {
			p.add(at+".licence.text", "must have a url or a file, and not both")
		}
		addresses := map[string]string{"source.url": s.Source.URL, "source.upstream": s.Source.Upstream, "licence.source": s.Licence.Source}
		if s.Licence.Text != nil {
			addresses["licence.text.url"] = s.Licence.Text.URL
		}
		for _, field := range slices.Sorted(maps.Keys(addresses)) {
			if err := CheckAddress(addresses[field]); err != nil {
				p.add(at+"."+field, "%v", err)
			}
		}
		if s.Vendored && !MayVendor(s.Licence.SPDX, s.Source.Address()) {
			p.add(at+".vendored", "the licence %s does not allow it", s.Licence.SPDX)
		}
		if s.Vendored && s.Licence.SPDX == LicenceCCBY && s.Licence.Attribution == "" {
			p.add(at+".licence.attribution", "is needed for %s", LicenceCCBY)
		}
		if text := s.Licence.Text; s.Vendored && text == nil {
			p.add(at+".licence.text", "is missing: a copy goes with the licence's text; run harness spec pin")
		} else if want := LicencePath(s.ID); text != nil && text.Path != want {
			p.add(at+".licence.text.path", "must be %s", want)
		}
		for j, pointer := range s.UncheckedPatterns {
			if !strings.HasPrefix(pointer, "/") || !strings.HasSuffix(pointer, "/pattern") {
				p.add(indexed(at+".uncheckedPatterns", j), "must be the pointer of a pattern")
			}
		}
		if want := SubsetPath(s.ID, s.Format); s.Subset.Path != want {
			p.add(at+".subset.path", "must be %s", want)
		}
		if want := IndexPath(s.ID); s.Index.Path != want {
			p.add(at+".index.path", "must be %s", want)
		}
	}
	return p
}

// Spec finds a pinned specification.
func (l *Lock) Spec(id string) (LockedSpec, bool) {
	for _, s := range l.Specs {
		if s.ID == id {
			return s, true
		}
	}
	return LockedSpec{}, false
}

// format is a FormatOf. What the lock does not have is OpenAPI: Folder.check says that it is missing.
func (l *Lock) format(id string) string {
	s, _ := l.Spec(id)
	return cmp.Or(s.Format, FormatOpenAPI)
}
