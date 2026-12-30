// Package client calls the depot with grpc-go, as a plugin would do it. Its messages are objects, made with the
// specification that the emulator has, so no Go code is generated from it. It is for tests.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
)

// Service is what the names of the methods begin with.
const Service = "depot.v1.Depot/"

// Object is a message in its JSON form.
type Object = map[string]any

// Client is a client of the depot.
type Client struct {
	conn grpc.ClientConnInterface
	spec *protospec.Spec
}

// New makes a client from a connection.
func New(conn grpc.ClientConnInterface) (*Client, error) {
	data, err := refgrpc.Contract.ReadFile("spec/depot.proto.txt")
	if err != nil {
		return nil, err
	}
	spec, err := protospec.Open(data)
	return &Client{conn, spec}, err
}

// Call calls a method that answers with one message, such as GetCrate.
func (c *Client) Call(ctx context.Context, method string, request Object, options ...grpc.CallOption) (Object, error) {
	d, in, err := c.message(method, request)
	if err != nil {
		return nil, err
	}
	out := dynamicpb.NewMessage(d.Output())
	if err := c.conn.Invoke(ctx, "/"+Service+method, in, out, options...); err != nil {
		return nil, err
	}
	return object(out)
}

// Stream calls a method that answers with a stream, and reads it to its end. What came before an error is there beside it.
func (c *Client) Stream(ctx context.Context, method string, request Object, options ...grpc.CallOption) ([]Object, error) {
	d, in, err := c.message(method, request)
	if err != nil {
		return nil, err
	}
	stream, err := c.conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, "/"+Service+method, options...)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(stream.SendMsg(in), stream.CloseSend()); err != nil {
		return nil, err
	}
	var all []Object
	for {
		out := dynamicpb.NewMessage(d.Output())
		if err := stream.RecvMsg(out); errors.Is(err, io.EOF) {
			return all, nil
		} else if err != nil {
			return all, err
		}
		one, err := object(out)
		if err != nil {
			return all, err
		}
		all = append(all, one)
	}
}

func (c *Client) message(method string, request Object) (protoreflect.MethodDescriptor, *dynamicpb.Message, error) {
	d := c.spec.Method(Service + method)
	if d == nil {
		return nil, nil, fmt.Errorf("the depot has no method %s", method)
	}
	data, err := json.Marshal(request)
	if err != nil {
		return nil, nil, err
	}
	in := dynamicpb.NewMessage(d.Input())
	return d, in, protojson.Unmarshal(data, in)
}

func object(m *dynamicpb.Message) (out Object, err error) {
	data, err := protojson.Marshal(m)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return out, dec.Decode(&out)
}
