package protobuf

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/http"

	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

// Unseal implements codec.Sealer. Fields with their default value are left out, as in the view.
func (c *Codec) Unseal(op string, req *codec.Request) []byte {
	known := c.operations[op]
	if known == nil {
		return nil
	}
	if m := c.request(known, req); m != nil {
		if v, ok := c.value(m, false); ok {
			return compact(v)
		}
		return nil
	}
	if v, ok := parsed(req.Body); ok && noREST(known.method) == nil { // JSON that does not fit is still JSON
		return compact(v)
	}
	return nil
}

// Seal implements codec.Sealer. An error of it says where something does not fit and which rule it breaks. A name that
// nothing declares is marked in it as package said does.
func (c *Codec) Seal(op string, req *codec.Request, status int, messages []any, more map[string]any) (*codec.Response, error) {
	resp := &codec.Response{Status: http.StatusOK, Header: http.Header{"Content-Type": {grpcwire.MediaType}}, Trailer: http.Header{}}
	known, overGRPC := c.operations[op], isGRPC(op, req)
	if known != nil && !overGRPC {
		if err := noREST(known.method); err != nil {
			return nil, err
		}
	}
	streams := known != nil && known.method.IsStreamingServer()
	switch isError := status >= http.StatusBadRequest; {
	case !isError && status != http.StatusOK:
		return nil, fmt.Errorf("the status %d is neither 200 nor an error", status)
	case !isError && known == nil:
		return nil, errors.New("nothing outside of the scope has an answer")
	case !isError && !streams && len(messages) != 1:
		return nil, fmt.Errorf("%s answers with one message, and there are %d", op, len(messages))
	case isError && !streams && len(messages) > 0:
		return nil, errors.New("an error has no message beside it")
	}
	for i, v := range messages {
		m, broken := c.encodeUpTo(math.MaxInt, known.method.Output(), v) // the handler has it in its memory already, and whoever reads it says what is too much
		if broken != nil {
			at := broken[0].shown
			if streams {
				at = fmt.Sprintf("/%d%s", i, at)
			}
			return nil, misfitError(at, broken[0].Rule)
		}
		if !overGRPC {
			return c.answerREST(req, m)
		}
		data, err := proto.MarshalOptions{Deterministic: true, AllowPartial: true}.Marshal(m)
		if err != nil {
			return nil, errors.New("a message cannot be written")
		}
		resp.Body = grpcwire.Frame(resp.Body, data)
	}
	failed, err := c.failure(status, more)
	if err != nil {
		return nil, err
	}
	if !overGRPC {
		return c.failREST(failed), nil
	}
	resp.Trailer.Set(grpcwire.StatusTrailer, fmt.Sprint(failed.GetCode()))
	if failed.GetMessage() != "" {
		resp.Trailer.Set(grpcwire.MessageTrailer, grpcwire.EncodeText(failed.GetMessage()))
	}
	if len(failed.GetDetails()) > 0 {
		data, err := proto.MarshalOptions{Deterministic: true}.Marshal(failed)
		if err != nil {
			return nil, errors.New("the details of the error cannot be written")
		}
		resp.Trailer.Set(grpcwire.DetailsTrailer, base64.RawStdEncoding.EncodeToString(data))
	}
	return resp, nil
}

func misfitError(at, rule string) error {
	if at == "" {
		return errors.New("the answer " + rule)
	}
	return errors.New(at + ": " + rule)
}

// failure reads what the kit says of an error: code, message and details. Without an error it is OK, and there is nothing
// to say.
func (c *Codec) failure(status int, more map[string]any) (*statuspb.Status, error) {
	if status < http.StatusBadRequest {
		if len(more) > 0 {
			return nil, errors.New("an answer that is no error has nothing beside its messages")
		}
		return &statuspb.Status{}, nil
	}
	code, out := grpcwire.CodeOf(status), &statuspb.Status{}
	for name, v := range more {
		text, isText := v.(string)
		list, isList := v.([]any)
		switch {
		case name == "message" && isText:
			out.Message = text
		case name == "code" && isText:
			named, ok := grpcwire.CodeNamed(text)
			if !ok || named == grpcwire.OK {
				return nil, errors.New("/code: is no code of an error, such as NOT_FOUND")
			}
			if sent := code.HTTP(); named.HTTP() != sent {
				why := fmt.Sprintf("/code: is a code of the status %d, and the status is %d", named.HTTP(), status)
				if sent != status { // gRPC has no code for it
					why += fmt.Sprintf(", which is sent as %d", sent)
				}
				return nil, errors.New(why)
			}
			code = named
		case name == "details" && isList:
			for i, one := range list {
				detail := &anypb.Any{}
				if (protojson.UnmarshalOptions{Resolver: c.types}).Unmarshal(compact(one), detail) != nil {
					return nil, fmt.Errorf("/details/%d: is none of the messages of google/rpc/error_details.proto or of the specification, with its type as @type", i)
				}
				out.Details = append(out.Details, detail)
			}
		default:
			return nil, fmt.Errorf("/%s: an error has message and code as texts and details as a list, and nothing else", said.Name(name))
		}
	}
	out.Code = int32(code) //nolint:gosec // there are 17
	return out, nil
}
