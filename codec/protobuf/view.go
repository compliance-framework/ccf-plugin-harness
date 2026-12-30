package protobuf

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
)

// View implements codec.Viewer. The request has no field with its default value, because nobody can tell whether the client
// set it. The answer has them, because that is what a client reads. An error has the form that it has over REST. A field of
// type bytes has its text, or its length.
func (c *Codec) View(op string, req *codec.Request, resp *codec.Response) (*codec.Request, *codec.Response) {
	seen := *req
	seen.Header, seen.Body = asJSON(req.Header), nil
	c = c.holding(&seen.Held) // only of the request: nobody looks for a credential in an answer
	known, overGRPC := c.operations[op], isGRPC(op, req)
	if known != nil {
		seen.RawQuery = c.legibleQuery(known.method.Input(), req.RawQuery)
		if m := c.request(known, req); m != nil {
			seen.Body = c.show([]*dynamicpb.Message{m}, false, false)
		} else if v, ok := parsed(req.Body); ok && !overGRPC && noREST(known.method) == nil { // JSON that does not fit is still JSON
			seen.Body = compact(c.legibleBody(known.method.Input(), req, v))
		}
	}
	c = c.holding(nil)
	if resp == nil {
		return &seen, nil
	}
	answer := *resp
	answer.Header, answer.Body = asJSON(resp.Header), nil
	if !overGRPC {
		if known == nil || noREST(known.method) == nil {
			answer.Body = c.showREST(known, resp)
		}
		return &seen, &answer
	}
	answer.Status = statusOf(resp)
	switch {
	case answer.Status >= http.StatusBadRequest:
		answer.Body = c.showError(resp, answer.Status)
	case known != nil:
		if messages, err := c.readMessages(known.method.Output(), resp.Header, resp.Body, maxAnswer); err == nil {
			answer.Body = c.show(messages, known.method.IsStreamingServer(), true)
		}
	}
	return &seen, &answer
}

func asJSON(h http.Header) http.Header {
	out := h.Clone()
	if out == nil {
		out = http.Header{}
	}
	out.Set("Content-Type", "application/json")
	return out
}

// show writes the one message, or the list of a stream. It is nil when that is not possible.
func (c *Codec) show(messages []*dynamicpb.Message, stream, defaults bool) []byte {
	list := []any{}
	for _, m := range messages {
		v, ok := c.value(m, defaults)
		if !ok {
			return nil
		}
		list = append(list, c.legible(m.Descriptor(), v))
	}
	switch {
	case stream:
		return compact(list)
	case len(list) == 1:
		return compact(list[0])
	}
	return nil
}

// value gives a message as JSON. ok is false for one that has no such form, such as an Any of an unknown type.
func (c *Codec) value(m proto.Message, defaults bool) (v any, ok bool) {
	return c.write(m, protojson.MarshalOptions{EmitDefaultValues: defaults})
}

func (c *Codec) write(m proto.Message, options protojson.MarshalOptions) (v any, ok bool) {
	options.AllowPartial, options.Resolver = true, c.types
	data, err := options.Marshal(m)
	if err == nil {
		return written(data)
	}
	m, paths := withoutMasks(m)
	if data, err = options.Marshal(m); err != nil || len(paths) == 0 {
		return nil, false
	}
	v, ok = written(data)
	return putBack(v, paths), ok
}

// parsed reads JSON as strictly as protobuf wants it: one value in UTF-8 with nothing behind it, and no name twice in an
// object. Go takes the last of two names, and puts another character in the place of what is none.
func parsed(data []byte) (v any, ok bool) {
	if !utf8.Valid(data) {
		return nil, false
	}
	v, err := codec.Decode(data)
	if err != nil || !isStrict(data) {
		return nil, false
	}
	return v, true
}

// written reads JSON that a library wrote.
func written(data []byte) (v any, ok bool) {
	v, err := codec.Decode(data)
	return v, err == nil
}

// isStrict looks into the texts of what is known to be JSON: for a name that an object has already, and for half of a pair
// of escapes that make one character.
func isStrict(data []byte) bool {
	var open []map[string]bool // the names so far of what is open; nil for a list
	isName := false            // whether the next text is a name
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '{':
			open, isName = append(open, map[string]bool{}), true
		case '[':
			open, isName = append(open, nil), false
		case '}', ']':
			open, isName = open[:len(open)-1], false
		case ',':
			isName = open[len(open)-1] != nil
		case '"':
			from := i
			for i++; data[i] != '"'; i++ {
				if data[i] == '\\' {
					i++
				}
			}
			raw := data[from+1 : i]
			escaped := bytes.IndexByte(raw, '\\') >= 0
			if escaped && halfPair(raw) {
				return false
			}
			if isName {
				names, text := open[len(open)-1], string(raw)
				if escaped {
					_ = json.Unmarshal(data[from:i+1], &text) // it is known to be JSON
				}
				if names[text] {
					return false
				}
				names[text] = true
			}
			isName = false
		}
	}
	return true
}

// halfPair tells whether a text with escapes has a surrogate without the other one of its pair.
func halfPair(text []byte) bool {
	unit := func(at int) rune {
		if len(text) < at+6 || text[at] != '\\' || text[at+1] != 'u' {
			return 0
		}
		n, _ := strconv.ParseUint(string(text[at+2:at+6]), 16, 16)
		return rune(n)
	}
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' {
			continue
		}
		if r := unit(i); utf16.IsSurrogate(r) {
			if utf16.DecodeRune(r, unit(i+6)) == utf8.RuneError {
				return true
			}
			i += 10
		}
		i++
	}
	return false
}

// compact writes JSON. The library puts spaces into it at random, so that nobody compares its text.
func compact(v any) []byte {
	var out strings.Builder
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) != nil {
		return nil
	}
	return []byte(strings.TrimSuffix(out.String(), "\n"))
}

// showError writes the status of an answer as Google's REST calls have it.
func (c *Codec) showError(resp *codec.Response, status int) []byte {
	code, ok := codeOf(resp)
	if !ok {
		return nil
	}
	whole, _ := readDetails(resp)
	v, _ := written(c.errorBody(status, code, grpcwire.DecodeText(trailer(resp, grpcwire.MessageTrailer)), whole.GetDetails()))
	return compact(c.legibleError(v))
}

func (c *Codec) errorBody(status int, code grpcwire.Code, message string, details []*anypb.Any) []byte {
	body := map[string]any{"code": status, "status": code.String(), "message": message}
	if len(details) > 0 {
		var list []any
		for _, one := range details {
			var v any
			ok := !c.nests(one.ProtoReflect(), maxAny)
			if ok {
				v, ok = c.value(one, false)
			}
			if !ok {
				v = map[string]any{"@type": one.GetTypeUrl()}
			}
			list = append(list, v)
		}
		body["details"] = list
	}
	return compact(map[string]any{"error": body})
}

// readDetails reads grpc-status-details-bin; nil when there is none.
func readDetails(resp *codec.Response) (*statuspb.Status, error) {
	text := trailer(resp, grpcwire.DetailsTrailer)
	if text == "" {
		return nil, nil
	}
	data, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(text, "="))
	if err != nil {
		return nil, errMessage
	}
	out := &statuspb.Status{}
	if proto.Unmarshal(data, out) != nil {
		return nil, errMessage
	}
	return out, nil
}
