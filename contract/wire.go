package contract

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// The headers of an emulator's answers that are the harness's own.
const (
	// GapHeader says that the emulator has no handler.
	GapHeader = "X-Emulator-Gap"
	// FaultHeader says that the emulator played a fault. Its value is the kind. Only the kit sets it, and
	// it proves nothing by itself, because the emulator is what is being judged.
	FaultHeader = "X-Emulator-Fault"
	// ErrorHeader says that the emulator itself is broken. Its value is why: panic, error, no-answer, no-json,
	// raw-body, status, code or members, for a protobuf specification also message, stream or details, and in which line of its code, such
	// as "panic at handlers/teams.go:42". Behind message is the field that does not fit, and never its value:
	// "message at handlers/teams.go:42: /size/width: is no int32". No verdict is given on such an answer, and the run is not judged.
	ErrorHeader = "X-Emulator-Error"
	// SplitHeader says that a page with a Link header has fewer items than the client asked for, because the last reset had
	// splitPages. Only the kit sets it. Without it a next page after a short one is a mistake of the emulator.
	SplitHeader = "X-Emulator-Split"
)

// EmulatorHeaders are the four. No handler can set one.
func EmulatorHeaders() []string { return []string{GapHeader, FaultHeader, ErrorHeader, SplitHeader} }

// InfoPath answers with an Info, and FaultsPath with PlantedFaults. ReadyPath is the proxy's own.
const (
	InfoPath   = "/_emu/info"
	FaultsPath = "/_emu/faults"
	ReadyPath  = "/_harness/ready"
)

// CaseHeader ties a request to a conformance case. Its prefix is the harness's own: no header with it
// is sent on.
const CaseHeader = "X-Harness-Case"

// RunHeader is in the answer at ReadyPath. It is the name of the folder with the proxy's reports, so that who started a proxy
// can tell it from another one at the same address.
const RunHeader = "X-Harness-Run"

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
	Instance    string   `json:"instance,omitempty"` // as in the creds.json that it wrote
}

// ResetRequest is the body of POST /_emu/reset. All of it can be left out.
type ResetRequest struct {
	Scenario   string `json:"scenario,omitempty" rule:"scenario" doc:"A scenario of the emulator's folder; when it is left out the one that the emulator was started with, which is baseline by default"`
	SplitPages bool   `json:"splitPages,omitempty" doc:"Until the next reset a list that fits on one page comes on several, three or more when it has three items, so that a client has to follow the pages that the answers lead to. Only where a vendor may give fewer items than were asked for: with a Link header, with a cursor, and for the connections of GraphQL. Never where the client counts pages or items by itself, and not for an operation with stopsEarly"`
}

// ClockRequest is the body of POST /_emu/clock. It has one of the two.
type ClockRequest struct {
	Advance string     `json:"advance,omitempty" rule:"duration"`
	Set     *time.Time `json:"set,omitempty"`
}

func (c *ClockRequest) check() []Problem {
	var p problems
	if (c.Advance == "") == (c.Set == nil) {
		p.add("", "must have advance or set, and not both")
	}
	return p
}

// ParseResetRequest reads the body of POST /_emu/reset.
func ParseResetRequest(name string, data []byte) (*ResetRequest, error) {
	return parse[ResetRequest](name, data)
}

// ParseClockRequest reads the body of POST /_emu/clock.
func ParseClockRequest(name string, data []byte) (*ClockRequest, error) {
	return parse[ClockRequest](name, data)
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
