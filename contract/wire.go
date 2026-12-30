package contract

import (
	"fmt"
	"net/url"
	"strings"
)

// The headers of an emulator's answers that are the harness's own.
const (
	// GapHeader says that the emulator has no handler.
	GapHeader = "X-Emulator-Gap"
	// FaultHeader says that the emulator played a fault. Its value is the kind. Only the kit sets it, and
	// it proves nothing by itself, because the emulator is what is being judged.
	FaultHeader = "X-Emulator-Fault"
)

// InfoPath answers with an Info. ReadyPath is the proxy's own.
const (
	InfoPath  = "/_emu/info"
	ReadyPath = "/_harness/ready"
)

// CaseHeader ties a request to a conformance case. Its prefix is the harness's own: no header with it
// is sent on.
const CaseHeader = "X-Harness-Case"

// Info is what an emulator says of itself. A reader looks at Contract first: with another number the
// rest can have another form.
type Info struct {
	Contract    int      `json:"contract"`
	Kit         string   `json:"kit"`
	Plugin      string   `json:"plugin"`
	ScopeSHA256 string   `json:"scopeSha256"`
	LockSHA256  string   `json:"lockSha256"`
	Handlers    []string `json:"handlers"`
	Missing     []string `json:"missing"`
}

// Header writes a gap as the value of GapHeader: not-implemented; op=<id>[; fields=<field>,...].
func (g Gap) Header() string {
	value := "not-implemented; op=" + escapeID(g.Op)
	if len(g.Fields) > 0 {
		fields := make([]string, len(g.Fields))
		for i, f := range g.Fields {
			fields[i] = escapeID(f)
		}
		value += "; fields=" + strings.Join(fields, ",")
	}
	return value
}

// ParseGap reads the value of GapHeader. A gap that is not well formed is a gap without a name.
func ParseGap(value string) *Gap {
	g := &Gap{Fields: []string{}}
	for part := range strings.SplitSeq(value, ";") {
		name, text, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch name {
		case "op":
			g.Op = unescapeID(text)
		case "fields":
			for f := range strings.SplitSeq(text, ",") {
				g.Fields = append(g.Fields, unescapeID(f))
			}
		}
	}
	return g
}

// escapeID percent-encodes what is not a letter, a digit or one of / . _ + -
func escapeID(id string) string {
	var b strings.Builder
	for _, c := range []byte(id) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("/._+-", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func unescapeID(text string) string {
	id, err := url.PathUnescape(text)
	if err != nil {
		return ""
	}
	return id
}
