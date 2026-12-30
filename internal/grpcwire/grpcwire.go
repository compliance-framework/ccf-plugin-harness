// Package grpcwire has what gRPC puts around a message: its frames, its codes, and how it writes the text of an error.
package grpcwire

import (
	"encoding/binary"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The headers and trailers that are gRPC's own.
const (
	StatusTrailer  = "Grpc-Status"
	MessageTrailer = "Grpc-Message"
	DetailsTrailer = "Grpc-Status-Details-Bin"
	TimeoutHeader  = "Grpc-Timeout"
	EncodingHeader = "Grpc-Encoding"
	MediaType      = "application/grpc"
)

// Code is the status of a call.
type Code int

// Those that the harness gives by itself.
const (
	OK                Code = 0
	Unknown           Code = 2
	ResourceExhausted Code = 8
	Unimplemented     Code = 12
	Unavailable       Code = 14
	Unauthenticated   Code = 16
)

// codesTable has the names and the statuses of HTTP by number, as google/rpc/code.proto says them.
var codesTable = []struct {
	name   string
	status int
}{
	{"OK", 200}, {"CANCELLED", 499}, {"UNKNOWN", 500}, {"INVALID_ARGUMENT", 400}, {"DEADLINE_EXCEEDED", 504}, {"NOT_FOUND", 404}, {"ALREADY_EXISTS", 409},
	{"PERMISSION_DENIED", 403}, {"RESOURCE_EXHAUSTED", 429}, {"FAILED_PRECONDITION", 400}, {"ABORTED", 409}, {"OUT_OF_RANGE", 400}, {"UNIMPLEMENTED", 501},
	{"INTERNAL", 500}, {"UNAVAILABLE", 503}, {"DATA_LOSS", 500}, {"UNAUTHENTICATED", 401},
}

// usual are the names of the codes of the statuses that several have. The first one would be wrong for 500.
var usual = map[int]string{http.StatusInternalServerError: "INTERNAL"}

func (c Code) known() bool { return c >= 0 && int(c) < len(codesTable) }

// String is the name of a code, such as NOT_FOUND.
func (c Code) String() string {
	if !c.known() {
		return "code " + strconv.Itoa(int(c))
	}
	return codesTable[c].name
}

// HTTP is the status of HTTP that stands for a code. One that there is not is like UNKNOWN.
func (c Code) HTTP() int {
	if !c.known() {
		return http.StatusInternalServerError
	}
	return codesTable[c].status
}

// CodeOf gives the code for a status of HTTP: the usual one, where several have it.
func CodeOf(status int) Code {
	for i, c := range codesTable {
		if c.status == status && (usual[status] == "" || usual[status] == c.name) {
			return Code(i)
		}
	}
	switch {
	case status >= 200 && status < 300:
		return OK
	case status >= 400 && status < 500:
		return 3 // INVALID_ARGUMENT
	}
	return Unknown
}

// CodeNamed finds a code by its name.
func CodeNamed(name string) (Code, bool) {
	i := slices.IndexFunc(codesTable, func(c struct {
		name   string
		status int
	}) bool {
		return c.name == name
	})
	return Code(i), i >= 0
}

// ParseCode reads grpc-status. ok is false for what is no code.
func ParseCode(text string) (c Code, ok bool) {
	n, err := strconv.Atoi(text)
	if err != nil || strconv.Itoa(n) != text || !Code(n).known() {
		return Unknown, false
	}
	return Code(n), true
}

// Ending gives the headers that say how a call ended: what came behind the body, or, where nothing followed the headers, the
// headers themselves. A client looks nowhere else.
func Ending(header, trailer http.Header, body []byte) http.Header {
	if len(body) > 0 {
		return trailer
	}
	for _, values := range trailer { // a trailer that was only promised has none
		if len(values) > 0 {
			return trailer
		}
	}
	return header
}

// CodeOfEnding reads the grpc-status of what Ending gives. ok is false when there is none, or more than one.
func CodeOfEnding(h http.Header) (c Code, ok bool) {
	if len(h.Values(StatusTrailer)) != 1 {
		return Unknown, false
	}
	return ParseCode(h.Get(StatusTrailer))
}

// IsCall tells whether a media type is one of gRPC, so that whoever sent it can read only answers in gRPC's form.
func IsCall(mediaType string) bool {
	plain, _, _ := strings.Cut(strings.ToLower(mediaType), ";")
	plain = strings.TrimSpace(plain)
	return plain == MediaType || strings.HasPrefix(plain, MediaType+"+")
}

// Message is what a frame has in it.
type Message struct {
	Compressed bool // as the header grpc-encoding says
	Data       []byte
}

const head = 5 // a byte that says whether the message is compressed, and four with its length

// Frame puts a message, not compressed, behind the five bytes that gRPC has before each, and all of it behind to.
func Frame(to, message []byte) []byte {
	to = append(to, 0)
	to = binary.BigEndian.AppendUint32(to, uint32(len(message))) //nolint:gosec // no message has 4 GiB
	return append(to, message...)
}

// ErrFrame is a body that is not made of whole frames.
var ErrFrame = errors.New("is not made of whole messages")

// Unframe takes the messages out of a body. They share its memory.
func Unframe(body []byte) ([]Message, error) {
	var out []Message
	for len(body) > 0 {
		if len(body) < head || body[0] > 1 || uint64(len(body)-head) < uint64(binary.BigEndian.Uint32(body[1:])) {
			return nil, ErrFrame
		}
		end := head + int(binary.BigEndian.Uint32(body[1:]))
		out, body = append(out, Message{body[0] == 1, body[head:end:end]}), body[end:]
	}
	return out, nil
}

// EncodeText writes a text as grpc-message has it: what is not plain ASCII, and the %, by its bytes.
func EncodeText(text string) string {
	var out strings.Builder
	for _, b := range []byte(text) {
		if b >= ' ' && b <= '~' && b != '%' {
			out.WriteByte(b)
			continue
		}
		const digits = "0123456789ABCDEF"
		out.Write([]byte{'%', digits[b>>4], digits[b&15]})
	}
	return out.String()
}

// DecodeText reads it. As the specification of gRPC wants it, what is not right stays as it is.
func DecodeText(text string) string {
	var out []byte
	for i := 0; i < len(text); i++ {
		if text[i] == '%' && i+2 < len(text) {
			if b, err := strconv.ParseUint(text[i+1:i+3], 16, 8); err == nil {
				out, i = append(out, byte(b)), i+2
				continue
			}
		}
		out = append(out, text[i])
	}
	return strings.ToValidUTF8(string(out), string(utf8.RuneError))
}
