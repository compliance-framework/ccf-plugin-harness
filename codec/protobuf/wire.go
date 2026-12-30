package protobuf

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"strings"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
)

// The most that the messages of a body can have when they are not compressed any more.
const (
	maxRequest = 10 << 20
	maxAnswer  = 50 << 20
)

// How deep messages can stand in each other. The libraries of other languages read no more than the first; the second is for
// messages in a google.protobuf.Any, each of which has all of the next one in it as bytes.
const (
	maxDepth = 100
	maxAny   = 10
)

// Why a body cannot be read. None of these repeats what the library says, which can have a value in it.
var (
	errEncoding = errors.New("is an encoding that the harness does not read: it has gzip")
	errPacked   = errors.New("has a compressed message, and no grpc-encoding says how")
	errUnpack   = errors.New("has a message that is not compressed as grpc-encoding says")
	errTooLarge = errors.New("has a message that is too large")
	errNested   = errors.New("has messages in each other that are too many")
	errMessage  = errors.New("has a message that cannot be read")
	errType     = errors.New("has a message of a type that the specification does not have")
)

// types finds the messages that an Any holds: those of the specification, and those of google/rpc/error_details.proto, with
// which every service of Google tells of an error, whether its files name them or not.
type types struct{ own *dynamicpb.Types }

var details = func() *protoregistry.Types {
	out := &protoregistry.Types{}
	all := errdetails.File_google_rpc_error_details_proto.Messages()
	for i := range all.Len() {
		if m, err := protoregistry.GlobalTypes.FindMessageByName(all.Get(i).FullName()); err == nil {
			_ = out.RegisterMessage(m) // each is there once
		}
	}
	return out
}()

func (t types) FindMessageByName(name protoreflect.FullName) (protoreflect.MessageType, error) {
	if m, err := t.own.FindMessageByName(name); err == nil {
		return m, nil
	}
	return details.FindMessageByName(name)
}

func (t types) FindMessageByURL(url string) (protoreflect.MessageType, error) {
	return t.FindMessageByName(protoreflect.FullName(url[strings.LastIndexByte(url, '/')+1:]))
}

func (t types) FindExtensionByName(name protoreflect.FullName) (protoreflect.ExtensionType, error) {
	return t.own.FindExtensionByName(name)
}

func (t types) FindExtensionByNumber(m protoreflect.FullName, n protoreflect.FieldNumber) (protoreflect.ExtensionType, error) {
	return t.own.FindExtensionByNumber(m, n)
}

// readMessages takes the messages out of a body of gRPC.
func (c *Codec) readMessages(d protoreflect.MessageDescriptor, h http.Header, body []byte, limit int) ([]*dynamicpb.Message, error) {
	encoding := cmp.Or(strings.ToLower(h.Get(grpcwire.EncodingHeader)), "identity")
	if encoding != "identity" && encoding != "gzip" {
		return nil, errEncoding
	}
	frames, err := grpcwire.Unframe(body)
	if err != nil {
		return nil, err
	}
	sent, memory := make([][]byte, len(frames)), 0
	for i, f := range frames {
		data := f.Data
		if f.Compressed {
			if encoding == "identity" {
				return nil, errPacked
			}
			if data, err = unpack(data, limit); err != nil {
				return nil, err
			}
		}
		if limit -= len(data); limit < 0 {
			return nil, errTooLarge
		}
		if memory += c.memoryOf(d, data, 0); memory > maxMemory {
			return nil, errTooMany
		}
		sent[i] = data
	}
	var out []*dynamicpb.Message
	for _, data := range sent {
		m := dynamicpb.NewMessage(d)
		if (proto.UnmarshalOptions{Resolver: c.types, AllowPartial: true, RecursionLimit: maxDepth}).Unmarshal(data, m) != nil {
			return nil, errMessage
		}
		if c.nests(m, maxAny) {
			return nil, errNested
		}
		out = append(out, m)
	}
	return out, nil
}

// nests tells whether more messages than most stand in each other by google.protobuf.Any.
func (c *Codec) nests(m protoreflect.Message, most int) (tooMany bool) {
	if m.Descriptor().FullName() == anyMessage {
		inside, err := c.open(m)
		return err == nil && inside != nil && (most == 0 || c.nests(inside, most-1))
	}
	m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case f.IsMap() && f.MapValue().Message() != nil:
			v.Map().Range(func(_ protoreflect.MapKey, v protoreflect.Value) bool {
				tooMany = c.nests(v.Message(), most)
				return !tooMany
			})
		case f.IsMap() || f.Message() == nil:
		case f.IsList():
			for i := 0; i < v.List().Len() && !tooMany; i++ {
				tooMany = c.nests(v.List().Get(i).Message(), most)
			}
		default:
			tooMany = c.nests(v.Message(), most)
		}
		return !tooMany
	})
	return tooMany
}

// open reads the message in a google.protobuf.Any; nil for one that has nothing in it.
func (c *Codec) open(m protoreflect.Message) (protoreflect.Message, error) {
	fields := m.Descriptor().Fields()
	url, data := m.Get(fields.ByName("type_url")).String(), m.Get(fields.ByName("value")).Bytes()
	if url == "" && len(data) == 0 {
		return nil, nil
	}
	kind, err := c.types.FindMessageByURL(url)
	if err != nil {
		return nil, errType
	}
	inside := kind.New()
	if (proto.UnmarshalOptions{Resolver: c.types, AllowPartial: true, RecursionLimit: maxDepth}).Unmarshal(data, inside.Interface()) != nil {
		return nil, errMessage
	}
	return inside, nil
}

func unpack(data []byte, limit int) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, errUnpack
	}
	out, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	switch {
	case err != nil:
		return nil, errUnpack
	case len(out) > limit:
		return nil, errTooLarge
	}
	return out, nil
}

// isGRPC tells whether a request came over gRPC, and not as a REST call.
func isGRPC(op string, req *codec.Request) bool {
	return grpcwire.IsCall(req.Header.Get("Content-Type")) || op != "" && req.Path == "/"+op
}

// trailer reads what gRPC sends behind the body. An answer without one, and without a body, has it among its headers.
func trailer(resp *codec.Response, name string) string {
	return grpcwire.Ending(resp.Header, resp.Trailer, resp.Body).Get(name)
}

// codeOf is the code of an answer; ok is false for one without a code that can be read.
func codeOf(resp *codec.Response) (code grpcwire.Code, ok bool) {
	return grpcwire.CodeOfEnding(grpcwire.Ending(resp.Header, resp.Trailer, resp.Body))
}

// statusOf is the status as HTTP has it. Without a code that can be read, a client takes the call for failed.
func statusOf(resp *codec.Response) int {
	if resp.Status != http.StatusOK {
		return resp.Status
	}
	code, _ := codeOf(resp)
	return code.HTTP()
}
