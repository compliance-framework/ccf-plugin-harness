// Package codec says what an exchange is in the terms of a specification, and what in it breaks the
// specification. There is one codec for each format.
package codec

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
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

// Shower is a codec for which the status alone does not tell what an answer shows of the scope.
type Shower interface {
	Shown(*Request, Match, *Response) Shown
}

// Shown is what an answer shows of the scope.
type Shown struct {
	Ops    []string // the operations that it is an answer of, without an error
	Fields []ShownField
	Has    []ShownField // the places of what it has, where Field is one as Teller has it, with the names of the schema
	Paged  []string     // those of Ops that were asked for a page after the first
	Pages  []ShownPage  // the pages of connections of which it says whether there is a next one, each as often as it has it
	Silent []string     // those of Ops with connections of which it says of none whether there is a next page
	Errors int          // how many it has beside its data, or in the place of it
}

// ShownField is a coordinate, or a place, of an operation of the scope that an answer had.
type ShownField struct{ Op, Field string }

// ShownPage is a page of a connection that an answer to an operation of the scope had.
type ShownPage struct {
	Op string
	Page
	Place string // In, and which of the objects there it belongs to
	Query string // what tells the text of its query from another, whatever its values, its cursors and its aliases are
	More  bool   // there is a page after it
	Next  string // the At of that page, when the answer gives a cursor
}

// Page is a page of a list. Of and At can hold values, so no report has them: they tell lists and pages from each other.
type Page struct {
	List string // as a report names it: the id of the operation, or of GraphQL the connection as Type.field, or its operation
	Of   string // which of the lists with that name it is: what a request says beside the page, such as the path and a filter
	At   string // which page; empty for the first
	In   string // of GraphQL, the fields around it with their arguments
	// Loose tells that the request can have left out a part of Of: some cursors hold what the first request asked for.
	Loose bool
	// Filter is what Of says beside the path, with its values, and Names are the names in it, which a report can have.
	Filter, Names string
}

// Pager is a codec that can tell whether a good answer says that there is a page after it. told is false when the answer does
// not say it where the codec looks. An operation whose pagination is none in the scope has no page after an answer. A Shower
// tells it itself.
type Pager interface {
	More(op string, req *Request, resp *Response) (more, told bool)
	// Next is what an answer gives to go on with its list: the address of the next page, or a cursor. A request that has one of
	// them has it among the Leads of its Match, whatever else it says. What begins with Told is a value beside the items: a
	// client that counts the pages itself can have to send it along.
	Next(op string, req *Request, resp *Response) []string
}

// Told begins what Pager.Next gives of values that lead nowhere by themselves, such as the id of a snapshot.
const Told = "told "

// Explainer is a codec that can tell why it knows no operation of a request. The text holds no value.
type Explainer interface{ WhyUnknown(*Request) string }

// Defaulter is a codec in whose answers a field that has the default value of its type cannot be told from one that the
// server forgot. unset are the places of such fields that had it everywhere in the answer, and set those of the others,
// both as Fields names a place.
type Defaulter interface {
	Defaults(op string, resp *Response) (unset, set []string)
}

// Doubter is a codec for which a request that lacks a field that it has to have can look like one that has it. It gives the
// places of such fields, as Fields names a place.
type Doubter interface {
	Unsure(op string, req *Request) []string
}

// Viewer is a codec whose messages are not JSON. Whoever shows them or looks for something in them, such as the reports,
// reads the view: the body as JSON in which every text is legible, and the status as HTTP has it. It is no message any more.
// Without resp only the request is shown. A body that cannot be read is nil in the view.
type Viewer interface {
	View(op string, req *Request, resp *Response) (*Request, *Response)
}

// Sealer is a codec that turns what a handler gives into what is sent, in the form that the request asked for. messages
// are JSON values; an operation that streams has any number of them, also before an error, and every other one has one, or
// none with an error. more is what is known of an error: message; code, a name such as FAILED_PRECONDITION, where the status
// has several; and details, a list of objects that have their type as @type.
//
// Unseal is the way back for a request: its message as JSON, for the handler. It is nil for one that cannot be read.
type Sealer interface {
	Unseal(op string, req *Request) []byte
	Seal(op string, req *Request, status int, messages []any, more map[string]any) (*Response, error)
}

// Selector is a codec that can tell the calls of one operation apart by their parameters, under the names that the
// specification has: those of the path and the query, the arguments of GraphQL, the fields of a request message.
type Selector interface {
	// Selects tells whether a scoped operation has a parameter with this name, and which ones it has.
	Selects(op, name string) (has []string, ok bool)
	// Fits tells whether a request has all of these values, each as a text. Of a list one item is enough.
	Fits(op string, req *Request, m Match, want map[string]string) bool
}

// Texts gives a value of JSON as it is compared with a text of the user's: a text, a number and a boolean as they are
// written, and of a list each item. Null and an object have none.
func Texts(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case json.Number:
		return []string{v.String()}
	case bool:
		return []string{strconv.FormatBool(v)}
	case []any:
		var out []string
		for _, item := range v {
			out = append(out, Texts(item)...)
		}
		return out
	}
	return nil
}

// Owner is a codec that knows which paths are its own, so a route to it has no prefix. The path is escaped.
type Owner interface {
	Owns(method, path string) bool
}

// Request is what the client sent.
type Request struct {
	Method   string
	Base     string // what the client's address has before Path, such as http://127.0.0.1:18080
	Path     string // escaped, as the client sent it
	RawQuery string
	Header   http.Header
	Body     []byte

	// Held is what the fields of type bytes hold, for the search for credentials: the body of a view has only the length of
	// what is no text. A Viewer fills it in; no report has it.
	Held []string
}

// Response is what the emulator answered.
type Response struct {
	Status  int
	Header  http.Header
	Trailer http.Header // what came after the body; gRPC has its status there
	Body    []byte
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
	Op       string            // empty when it is unknown; several of a GraphQL document are joined with +
	Path     string            // as the specification writes it, such as /orgs/{org}
	Fields   []string          // GraphQL fields that are not in the scope, sorted
	Params   map[string]string // path parameters, unescaped
	Status   MatchStatus
	NextPage bool // the request asks for a page after the first
	// Pages are the pages that the request asks for. Of GraphQL they are those after the first, and in any other format there
	// is one.
	Pages  []Page
	Leads  []string // what an answer can have given for this request, the surest first, as Pager.Next has it
	Stream string   // who sends more than one message, as contract.StreamServer and the others; empty when nobody does
}

// Finding is one thing that breaks the specification. It says where and which rule, and never holds
// the value.
type Finding struct{ Kind, At, Rule string }

// OverLimit is the kind of the finding that a message is over a limit of the harness. That is nobody's mistake, so the exchange
// is not judged. Its rule is the name of the limit, such as too-large.
const OverLimit = "over-limit"

// Decode reads one JSON value and nothing after it. A number keeps its digits.
func Decode(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("there is something after the value")
	}
	return v, nil
}

// IsJSON tells whether a media type is JSON, whatever parameters it has.
func IsJSON(mediaType string) bool {
	plain, _, _ := strings.Cut(strings.ToLower(mediaType), ";")
	plain = strings.TrimSpace(plain)
	return plain == "application/json" || strings.HasSuffix(plain, "+json")
}
