package protobuf

import (
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

const routedBy = "X-Goog-Request-Params"

var timeout = regexp.MustCompile(`^[0-9]{1,8}[HMSmun]$`)

// CheckRequest implements codec.Codec.
func (c *Codec) CheckRequest(req *codec.Request, m codec.Match) []codec.Finding {
	op := c.operations[m.Op]
	if op == nil {
		return nil
	}
	f := &findings{list: codec.CheckAuth(codec.WithParams(req.Header, req.RawQuery, c.signIn), c.signIn, m.Op, false)}
	if !isGRPC(m.Op, req) {
		c.checkREST(f, op, req)
		return f.list
	}
	if req.Method != http.MethodPost {
		f.add(contract.ReqContentType, "method", "is not POST")
	}
	readable := f.media(contract.ReqContentType, req.Header)
	if !slices.ContainsFunc(req.Header.Values("Te"), func(v string) bool { return strings.EqualFold(strings.TrimSpace(v), "trailers") }) {
		f.add(contract.ReqHeaderMissing, "header/te", "is not trailers")
	}
	if v := req.Header.Values(grpcwire.TimeoutHeader); len(v) > 1 || len(v) == 1 && !timeout.MatchString(v[0]) {
		f.add(contract.ReqParamInvalid, "header/grpc-timeout", "is no timeout of gRPC")
	}
	if !readable {
		return f.list
	}
	messages, err := c.readMessages(op.method.Input(), req.Header, req.Body, maxRequest)
	switch {
	case err != nil:
		f.add(contract.ReqBodyInvalid, "body", err.Error())
	case len(messages) != 1:
		f.add(contract.ReqBodyInvalid, "body", "is not one message")
	default:
		c.checkMessages(f, reflected(messages), false, op.method.Output())
		c.checkEntries(f, op.method.Input(), sent(req.Header, req.Body, maxRequest), false, true)
		c.checkNames(f, op, messages[0])
		f.routed(op.method, req.Header, messages[0])
	}
	return f.list
}

// CheckResponse implements codec.Codec.
func (c *Codec) CheckResponse(req *codec.Request, m codec.Match, resp *codec.Response) []codec.Finding {
	op := c.operations[m.Op]
	if op == nil {
		return nil
	}
	f := &findings{}
	if !isGRPC(m.Op, req) {
		c.checkRESTAnswer(f, op, req, resp)
		return f.list
	}
	if resp.Status != http.StatusOK {
		f.add(contract.ResStatusUndeclared, "status", "is not 200, which every answer of gRPC has")
		return f.list
	}
	readable := f.media(contract.ResContentType, resp.Header)
	code, ok := codeOf(resp)
	switch {
	case !ok:
		f.add(contract.ResHeaderMissing, "trailer/grpc-status", "is missing or there twice, or no number from 0 to 16")
	case code != grpcwire.OK && !c.expected(op, resp, code.HTTP()):
		f.add(contract.ResStatusUndeclared, "trailer/grpc-status", "is not declared")
	}
	if ok {
		c.checkDetails(f, resp, code)
	}
	if !readable {
		return f.list
	}
	messages, err := c.readMessages(op.method.Output(), resp.Header, resp.Body, maxAnswer)
	streams := op.method.IsStreamingServer()
	switch {
	case err != nil:
		f.add(contract.ResBodyInvalid, "body", err.Error())
		return f.list
	case ok && code == grpcwire.OK && !streams && len(messages) != 1:
		f.add(contract.ResBodyInvalid, "body", "is not one message")
	case ok && code != grpcwire.OK && !streams && len(messages) > 0:
		f.add(contract.ResBodyInvalid, "body", "an error has no message beside it")
	}
	c.checkMessages(f, reflected(messages), streams, nil)
	c.checkEntries(f, op.method.Output(), sent(resp.Header, resp.Body, maxAnswer), streams, false)
	if asked := c.request(op, req); asked != nil && len(messages) == 1 && !streams {
		c.checkPage(f, op, asked, messages[0])
	}
	return f.list
}

// sent gives the messages of a body as they were written. It is for a body that readMessages could read.
func sent(h http.Header, body []byte, limit int) [][]byte {
	frames, _ := grpcwire.Unframe(body)
	out := make([][]byte, len(frames))
	for i, one := range frames {
		if out[i] = one.Data; one.Compressed && strings.EqualFold(h.Get(grpcwire.EncodingHeader), "gzip") {
			out[i], _ = unpack(one.Data, limit)
		}
	}
	return out
}

func reflected(messages []*dynamicpb.Message) []protoreflect.Message {
	var out []protoreflect.Message
	for _, m := range messages {
		out = append(out, m)
	}
	return out
}

// media checks how the messages are written, and tells whether they can be read.
func (f *findings) media(kind string, h http.Header) bool {
	readable := true
	if plain, _, err := mime.ParseMediaType(h.Get("Content-Type")); err != nil || plain != grpcwire.MediaType && plain != grpcwire.MediaType+"+proto" {
		f.add(kind, "header/content-type", "is not "+grpcwire.MediaType)
		readable = false
	}
	switch strings.ToLower(h.Get(grpcwire.EncodingHeader)) {
	case "", "identity", "gzip":
	default:
		f.add(kind, "header/grpc-encoding", errEncoding.Error())
		readable = false
	}
	return readable
}

// expected tells whether the status of an error is known: the plan lists it for the operation, or it is that of a fault
// that the scope lists. The header of a fault comes from the program that is being judged, so it counts only for a kind
// in the scope, and only with a status that the kind can have.
func (c *Codec) expected(op *operation, resp *codec.Response, status int) bool {
	if slices.Contains(op.Errors, status) {
		return true
	}
	switch kind := resp.Header.Get(contract.FaultHeader); kind {
	case contract.FaultRateLimit:
		return c.faults[kind] && status == http.StatusTooManyRequests
	case contract.FaultServerError:
		return c.faults[kind] && slices.Contains([]int{http.StatusInternalServerError, http.StatusServiceUnavailable, http.StatusGatewayTimeout}, status)
	}
	return false
}

// checkDetails compares the details of an error with the trailers beside them, and looks whether a client can read each.
func (c *Codec) checkDetails(f *findings, resp *codec.Response, code grpcwire.Code) {
	const at = "trailer/grpc-status-details-bin"
	whole, err := readDetails(resp)
	switch {
	case err != nil:
		f.add(contract.ResErrorEnvelope, at, "is no google.rpc.Status")
		return
	case whole == nil:
		return
	case int(whole.GetCode()) != int(code):
		f.add(contract.ResErrorEnvelope, at, "has another code than grpc-status")
	case whole.GetMessage() != grpcwire.DecodeText(trailer(resp, grpcwire.MessageTrailer)):
		f.add(contract.ResErrorEnvelope, at, "has another message than grpc-message")
	}
	for i, one := range whole.GetDetails() {
		broken := &findings{}
		if c.nests(one.ProtoReflect(), maxAny) {
			f.add(contract.ResErrorEnvelope, at+"/details/"+strconv.Itoa(i), errNested.Error())
			continue
		}
		c.checkMessages(broken, []protoreflect.Message{one.ProtoReflect()}, false, nil)
		if data, err := proto.Marshal(one); err == nil {
			c.checkEntries(broken, one.ProtoReflect().Descriptor(), [][]byte{data}, false, false)
		}
		for _, b := range broken.list {
			f.add(contract.ResErrorEnvelope, at+"/details/"+strconv.Itoa(i)+strings.TrimPrefix(b.At, "body"), b.Rule)
		}
	}
}

// routed compares the header that a client library sends for the load balancers with the request. A method with a
// google.api.routing of its own can have other names in it, and those are not judged.
func (f *findings) routed(method protoreflect.MethodDescriptor, h http.Header, m protoreflect.Message) {
	const at = "header/x-goog-request-params"
	if _, own := protospec.Option(method, "google.api.routing"); own {
		return
	}
	for _, text := range h.Values(routedBy) {
		pairs, err := url.ParseQuery(text)
		if err != nil {
			f.add(contract.ReqParamInvalid, at, "is not made of names and values")
			continue
		}
		for name, values := range pairs {
			want, ok := plainValue(m, name)
			switch {
			case !ok:
				f.add(contract.ReqParamInvalid, at, "names no field of the request that has one value")
			case slices.ContainsFunc(values, func(v string) bool { return !slices.Contains(want, v) }):
				f.add(contract.ReqParamInvalid, at, "has another value than the request")
			}
		}
	}
}

// plainValue reads the field that a path such as asset.name leads to, as the texts that can stand for it.
func plainValue(m protoreflect.Message, path string) (texts []string, ok bool) {
	name, rest, deeper := strings.Cut(path, ".")
	f := fieldOf(m.Descriptor(), name)
	switch {
	case f == nil || f.IsList() || f.IsMap():
		return nil, false
	case deeper && f.Message() != nil:
		return plainValue(m.Get(f).Message(), rest)
	case deeper || f.Message() != nil || f.Kind() == protoreflect.BytesKind:
		return nil, false
	case f.Enum() != nil:
		number := m.Get(f).Enum()
		texts = []string{strconv.Itoa(int(number))}
		if v := f.Enum().Values().ByNumber(number); v != nil {
			texts = append(texts, string(v.Name()))
		}
		return texts, true
	}
	return []string{m.Get(f).String()}, true
}
