package protobuf

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

func jsonAnswer(status int, body []byte) *codec.Response {
	return &codec.Response{Status: status, Header: http.Header{"Content-Type": {"application/json; charset=UTF-8"}}, Body: body}
}

// answerREST writes a message as Google's servers do: a field with its default value is left out, and an enum is a number
// when the client asked for that.
func (c *Codec) answerREST(req *codec.Request, m *dynamicpb.Message) (*codec.Response, error) {
	query, _ := splitQuery(req.RawQuery) // its check finds what is wrong with it
	numbers := query.Get("$alt") == enumNumbers || query.Get("alt") == enumNumbers
	v, ok := c.write(m, protojson.MarshalOptions{UseEnumNumbers: numbers})
	if !ok {
		return nil, errors.New("the answer has a value that has no form in JSON")
	}
	return jsonAnswer(http.StatusOK, compact(v)), nil
}

// failREST writes an error. Its status is that of its code, so that a client learns the same over gRPC.
func (c *Codec) failREST(failed *statuspb.Status) *codec.Response {
	code := grpcwire.Code(failed.GetCode())
	return jsonAnswer(code.HTTP(), c.errorBody(code.HTTP(), code, failed.GetMessage(), failed.GetDetails()))
}

// showREST gives the body of an answer: a message with its default values and the names of its enums, as over gRPC, and
// any other JSON as it is. nil when it is no JSON.
func (c *Codec) showREST(op *operation, resp *codec.Response) []byte {
	value, ok := parsed(resp.Body)
	if !ok {
		return nil
	}
	if op == nil || resp.Status != http.StatusOK {
		return compact(c.legibleError(value))
	}
	if m, broken := c.encode(op.method.Output(), value); broken == nil {
		return c.show([]*dynamicpb.Message{m}, false, true)
	}
	return compact(c.legible(op.method.Output(), value))
}

func (c *Codec) checkRESTAnswer(f *findings, op *operation, req *codec.Request, resp *codec.Response) {
	if err := noREST(op.method); err != nil {
		f.add(contract.ResBodyInvalid, "body", err.Error())
		return
	}
	if resp.Status != http.StatusOK && !c.expected(op, resp, resp.Status) {
		f.add(contract.ResStatusUndeclared, "status", "is not declared")
	}
	if !codec.IsJSON(resp.Header.Get("Content-Type")) {
		f.add(contract.ResContentType, "header/content-type", "is not JSON")
	}
	value, ok := parsed(resp.Body)
	switch {
	case !ok:
		f.add(contract.ResBodyInvalid, "body", notStrict)
		return
	case resp.Status >= http.StatusBadRequest:
		c.checkErrorBody(f, value, resp.Status)
		return
	case resp.Status != http.StatusOK:
		return
	}
	m, broken := c.encode(op.method.Output(), value)
	for _, b := range broken {
		one := b.finding()
		f.add(one.Kind, one.At, one.Rule)
	}
	if m == nil {
		return
	}
	c.checkMessages(f, []protoreflect.Message{m}, false, nil)
	if asked := c.request(op, req); asked != nil {
		c.checkPage(f, op, asked, m)
	}
}

// checkErrorBody judges an error as AIP-193 has it: the code of HTTP, the name of the one of gRPC, a message and details.
func (c *Codec) checkErrorBody(f *findings, value any, status int) {
	add := func(at, rule string) { f.add(contract.ResErrorEnvelope, at, rule) }
	whole, _ := value.(map[string]any)
	body, isObject := whole["error"].(map[string]any)
	if !isObject || len(whole) != 1 {
		add("body", "is not an object with error and nothing else")
		return
	}
	for _, name := range slices.Sorted(maps.Keys(body)) {
		if !slices.Contains([]string{"code", "message", "status", "details"}, name) {
			add("/error/"+oas.Escape(name), "is not declared")
		}
	}
	if code, _ := body["code"].(json.Number); code.String() != strconv.Itoa(status) {
		add("/error/code", "is not the status of the answer")
	}
	if _, isText := body["message"].(string); !isText {
		add("/error/message", "is no text")
	}
	name, _ := body["status"].(string)
	if code, known := grpcwire.CodeNamed(name); !known || code.HTTP() != status {
		add("/error/status", "is no code that has the status of the answer")
	}
	list, isList := body["details"].([]any)
	if _, there := body["details"]; there && !isList {
		add("/error/details", "is no list")
	}
	for i, one := range list {
		at, detail := "/error/details/"+strconv.Itoa(i), &anypb.Any{}
		if (protojson.UnmarshalOptions{Resolver: c.types}).Unmarshal(compact(one), detail) != nil {
			add(at, "is none of the messages of google/rpc/error_details.proto or of the specification, with its type as @type")
			continue
		}
		broken := &findings{}
		c.checkMessages(broken, []protoreflect.Message{detail.ProtoReflect()}, false, nil)
		for _, b := range broken.list {
			add(at+strings.TrimPrefix(b.At, "body"), b.Rule)
		}
	}
}
