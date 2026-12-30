// Package codec says what an exchange is in the terms of a specification, and what in it breaks the
// specification. There is one codec for each format.
package codec

import (
	"net/http"
	"strings"
)

// Codec reads the exchanges of one specification. Its methods can be called at the same time.
type Codec interface {
	// Identify finds the operation of a request in the index of the full specification.
	Identify(*Request) Match
	// CheckRequest lists what breaks the specification. The match has to be Scoped.
	CheckRequest(*Request, Match) []Finding
	// CheckResponse does the same for the answer to the request.
	CheckResponse(*Request, Match, *Response) []Finding
}

// Teller is a codec that can tell which of the fields that the specification declares a good answer has, and which it
// lacks. That is no finding: a vendor can leave out a field that is not required, and an emulator can forget it.
type Teller interface {
	Fields(op string, resp *Response) (has, lacks []string)
}

// Request is what the client sent.
type Request struct {
	Method   string
	Base     string // what the client's address has before Path, such as http://127.0.0.1:18080
	Path     string // escaped, as the client sent it
	RawQuery string
	Header   http.Header
	Body     []byte
}

// Response is what the emulator answered.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// MatchStatus says where an operation was found.
type MatchStatus int

// The statuses. The zero value is Unknown.
const (
	Unknown  MatchStatus = iota // not in the specification
	Unscoped                    // in the specification, not in the scope
	Scoped
)

// Match is the operation of a request.
type Match struct {
	Op       string            // empty when it is unknown
	Path     string            // as the specification writes it, such as /orgs/{org}
	Fields   []string          // GraphQL fields that are not in the scope, sorted
	Params   map[string]string // path parameters, unescaped
	Status   MatchStatus
	NextPage bool // the request asks for a page after the first
}

// Finding is one thing that breaks the specification. It says where and which rule, and never holds
// the value.
type Finding struct{ Kind, At, Rule string }

// IsJSON tells whether a media type is JSON, whatever parameters it has.
func IsJSON(mediaType string) bool {
	plain, _, _ := strings.Cut(strings.ToLower(mediaType), ";")
	plain = strings.TrimSpace(plain)
	return plain == "application/json" || strings.HasSuffix(plain, "+json")
}
