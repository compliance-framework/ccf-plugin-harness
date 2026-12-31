package proxy

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/smithy"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
	"github.com/compliance-framework/ccf-plugin-harness/internal/hostmap"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// firstWait is how long a call that is refused whatever it says has for its first message.
const firstWait = 500 * time.Millisecond

// isCall tells whether a request is a call over gRPC. Its client reads only answers in the form of gRPC.
func isCall(h http.Header) bool { return grpcwire.IsCall(h.Get("Content-Type")) }

// refusedEarly tells whether a call is answered before its end: one of a method that nobody knows, and one whose client
// sends a stream. Such a client can wait for an answer before it ends its side, so a proxy that reads the whole request
// first would wait for ever. No other format describes a call over gRPC.
func refusedEarly(route *hostmap.Route, req *codec.Request) bool {
	if !isCall(req.Header) {
		return false
	}
	if route == nil {
		return true
	}
	if _, ok := route.Codec.(codec.Owner); !ok {
		return true
	}
	m := route.Codec.Identify(req)
	return m.Status == codec.Unknown || m.Stream == contract.StreamClient || m.Stream == contract.StreamBidi
}

// refuseEarly gives the answer to such a call. It is never one of the scope: contract.Open takes no scope with a stream
// from the client, and what comes over gRPC to the path of another format is no operation of it.
func refuseEarly(m *codec.Match) (status int, message string) {
	if m.Stream == "" {
		*m = codec.Match{}
	}
	if m.Status == codec.Unscoped {
		return http.StatusNotImplemented, "harness: the method is not in the scope, and none to which the client sends a stream can be"
	}
	return http.StatusNotImplemented, "harness: no specification of the plan has this method"
}

// firstMessage reads the first message of a call, or what there is of it when its time is over. No more is needed of a
// call that is refused.
func firstMessage(w http.ResponseWriter, r *http.Request) []byte {
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(firstWait)) // the server's connections have deadlines
	if r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close") // what comes after the message is no request
	}
	head := make([]byte, len(grpcwire.Frame(nil, nil)))
	n, err := io.ReadFull(r.Body, head)
	if size := binary.BigEndian.Uint32(head[1:]); err == nil && size <= maxRequest {
		message, _ := io.ReadAll(io.LimitReader(r.Body, int64(size)))
		return append(head, message...)
	}
	return head[:n]
}

// isTakenBack tells whether a call ended before its request did because its client gave it up. Over HTTP/2 that is an
// ordinary thing: a client library sends a call in two parts, and can take it back between them. The call can as well be one
// that the server refused, for its own length or for a frame that nobody can read, and err is alike then. So it counts what
// the client sent: the end of the stream, or that of the connection.
func isTakenBack(r *http.Request, err error) bool {
	c, _ := r.Context().Value(connectionKey{}).(*connection)
	if !isCall(r.Header) || c == nil {
		return false
	}
	if reset, ok := errors.AsType[streamError](err); ok {
		_, back := c.back.Load(reset.StreamID)
		return back
	}
	return err.Error() == "client disconnected" && !c.hungUp.Load()
}

// streamError is what the error of net/http for a stream that was reset turns into: it does so for each type with these
// fields.
type streamError struct {
	StreamID uint32
	Code     uint32
	Cause    error
}

func (e streamError) Error() string {
	return fmt.Sprintf("stream %d was reset with %d", e.StreamID, e.Code)
}

// binaries gives what the values of a header have in them whose name ends in -bin. gRPC sends such metadata in base64, with or
// without padding, and can put several values into a line.
func binaries(name, line string) (out []string) {
	if !strings.HasSuffix(name, "-Bin") {
		return nil
	}
	for one := range strings.SplitSeq(line, ",") {
		if data, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(one), "=")); err == nil {
			out = append(out, string(data))
		}
	}
	return out
}

// takenBack fills in what there is to say of such a call. What it is and whose credential it has stands in the part that
// came.
func (p *Proxy) takenBack(e *report.Exchange, route *hostmap.Route) {
	if route != nil && !own(e.Request.Path) {
		e.Match = route.Codec.Identify(e.Request)
		e.Names, _ = route.Codec.(codec.Namer)
	}
	p.findForeign(e)
	e.Error = contract.ClientGone
}

// forwardCall puts back what a call needs on its way to the emulator. A client's word on compression is left out, so that
// the emulator answers with what can be read as it is.
func forwardCall(out, in http.Header) {
	if !isCall(in) {
		return
	}
	if te := in.Values("Te"); te != nil {
		out["Te"] = te
	}
	out.Del("Grpc-Accept-Encoding")
}

// statusOf is the status of an answer as HTTP has it. One of gRPC has its own beside HTTP's, and one of AWS has a code that
// says more than its status.
func statusOf(e *report.Exchange, resp *codec.Response) int {
	if aws, ok := e.Viewer.(*smithy.Codec); ok {
		return aws.Meaning(resp)
	}
	if !isCall(e.Request.Header) || resp.Status != http.StatusOK {
		return resp.Status
	}
	code, _ := grpcwire.CodeOfEnding(grpcwire.Ending(resp.Header, resp.Trailer, resp.Body)) // what is no code is like UNKNOWN
	return code.HTTP()
}

// refuseCall answers a call in the place of the emulator. Its status is in the header alone, as that of every error is that
// has no message before it.
func refuseCall(w http.ResponseWriter, status int, message string) {
	code := grpcwire.CodeOf(status)
	switch status {
	case http.StatusRequestEntityTooLarge:
		code = grpcwire.ResourceExhausted
	case http.StatusBadGateway:
		code = grpcwire.Unavailable
	}
	h := w.Header()
	h.Set("Content-Type", grpcwire.MediaType)
	h.Set(grpcwire.StatusTrailer, strconv.Itoa(int(code)))
	h.Set(grpcwire.MessageTrailer, grpcwire.EncodeText(message))
	w.WriteHeader(http.StatusOK)
}

// restError is an error of a protobuf specification for a client that speaks REST.
func restError(status int, message string) map[string]any {
	return map[string]any{"error": map[string]any{"code": status, "message": message, "status": grpcwire.CodeOf(status).String()}}
}

// aws gives the codec of a service of AWS; nil for any other specification.
func (p *Proxy) aws(spec string) *smithy.Codec {
	for _, r := range p.routes {
		if c, ok := r.Codec.(*smithy.Codec); ok && r.Spec == spec {
			return c
		}
	}
	return nil
}
