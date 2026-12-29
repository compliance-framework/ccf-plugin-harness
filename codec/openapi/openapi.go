package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// Codec judges the exchanges of one OpenAPI specification.
type Codec struct {
	router     *router
	operations map[string]*operation // the scoped ones
	schemas    schemas
	paths      map[string]string // of every operation of the index
	config     *contract.Config
	faults     map[string]bool // those of the scope
	form       contract.ErrorEnvelope
	envelope   *openapi3.Schema // of form; nil when harness.yaml says that the errors have none
}

var _ codec.Codec = (*Codec)(nil)

// operation is a scoped operation.
type operation struct {
	contract.ScopeOperation
	route      *routers.Route
	params     []*openapi3.Parameter
	undeclared map[string]bool // query parameters that the vendor documents outside its specification
	exchange   bool            // it turns a signed JWT into a token
}

// New makes the codec of one specification of a contract folder.
func New(folder *contract.Folder, id string) (*Codec, error) {
	spec := folder.Specs[id]
	if spec == nil || spec.Format != contract.FormatOpenAPI {
		return nil, fmt.Errorf("the contract has no OpenAPI specification %s", id)
	}
	doc, err := oas.Load(spec.SubsetData, spec.UncheckedPatterns)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", spec.Subset.Path, err)
	}
	c := &Codec{operations: map[string]*operation{}, schemas: newSchemas(doc), paths: map[string]string{}, config: folder.Config, faults: map[string]bool{}}
	for _, fault := range folder.Scope.Faults {
		c.faults[fault] = true
	}
	for _, op := range spec.Index.Operations {
		c.paths[op.ID] = op.Path
	}
	var ok bool
	if c.form, ok = folder.Config.Envelope(id); ok {
		name := strings.TrimPrefix(c.form.Schema, "#/components/schemas/")
		envelope := doc.Components.Schemas[name]
		if envelope == nil {
			return nil, fmt.Errorf("%s: does not have the schema of the error envelope, %s; run harness spec pin", spec.Subset.Path, name)
		}
		c.envelope = envelope.Value
	}
	if c.router, err = newRouter(spec.Index.Operations); err != nil {
		return nil, fmt.Errorf("%s: %w", spec.LockedSpec.Index.Path, err)
	}
	routes := map[string]*routers.Route{}
	for path, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			name := op.OperationID
			if name == "" {
				name = method + " " + path
			}
			routes[name] = &routers.Route{Spec: doc, Path: path, PathItem: item, Method: method, Operation: op}
		}
	}
	for _, s := range folder.Scope.Operations {
		if s.Spec != id {
			continue
		}
		route := routes[s.ID]
		if route == nil {
			return nil, fmt.Errorf("%s: does not have %s, which is in the scope; run harness spec pin", spec.Subset.Path, s.ID)
		}
		op := &operation{ScopeOperation: s, route: route, params: parameters(route), undeclared: map[string]bool{}}
		for _, p := range folder.Config.UndeclaredParams {
			if p.Op == s.ID {
				op.undeclared[p.Name] = true
			}
		}
		for _, exchange := range folder.Scope.Requests.TokenExchange {
			op.exchange = op.exchange || exchange == s.ID
		}
		c.operations[s.ID] = op
	}
	return c, nil
}

// parameters are those of the operation, and those of its path that it does not replace.
func parameters(route *routers.Route) []*openapi3.Parameter {
	var out []*openapi3.Parameter
	for _, p := range route.Operation.Parameters {
		out = append(out, p.Value)
	}
	for _, p := range route.PathItem.Parameters {
		if route.Operation.Parameters.GetByInAndName(p.Value.In, p.Value.Name) == nil {
			out = append(out, p.Value)
		}
	}
	return out
}

// Identify implements codec.Codec.
func (c *Codec) Identify(req *codec.Request) codec.Match {
	id, params, ok := c.router.find(req.Method, req.Path)
	if !ok {
		return codec.Match{}
	}
	m := codec.Match{Op: id, Path: c.paths[id], Params: params, Status: codec.Unscoped}
	if op := c.operations[id]; op != nil {
		m.Status, m.NextPage = codec.Scoped, op.nextPage(req.RawQuery)
	}
	return m
}

// CheckRequest implements codec.Codec.
func (c *Codec) CheckRequest(req *codec.Request, m codec.Match) []codec.Finding {
	op := c.operations[m.Op]
	if op == nil {
		return nil
	}
	f := &findings{}
	f.list = codec.CheckAuth(req.Header, op.exchange)
	c.checkParameters(f, op, req, m)
	c.checkBody(f, op, req)
	return f.list
}

func (c *Codec) checkBody(f *findings, op *operation, req *codec.Request) {
	body := bytes.TrimSpace(req.Body)
	ref := op.route.Operation.RequestBody
	if len(body) == 0 || string(body) == "null" && (ref == nil || !ref.Value.Required) {
		// A client that encodes a nil value sends null, and means that it sends nothing.
		if ref != nil && ref.Value.Required {
			f.add(contract.ReqBodyInvalid, "body", "is missing")
		}
		return
	}
	if ref == nil {
		f.add(contract.ReqBodyFieldUndeclared, "body", "the operation takes no body")
		return
	}
	media, isJSON, ok := f.media(contract.ReqContentType, req.Header, ref.Value.Content)
	if !ok || !isJSON || media.Schema == nil {
		return
	}
	value, err := decode(req.Body)
	if err != nil {
		f.add(contract.ReqBodyInvalid, "body", "is not JSON")
		return
	}
	c.schemas.check(f, media.Schema.Value, value, asRequest, contract.ReqBodyInvalid, contract.ReqBodyFieldUndeclared)
}

// media finds the declared media type of a body.
func (f *findings) media(kind string, h http.Header, declared openapi3.Content) (media *openapi3.MediaType, isJSON, ok bool) {
	text := h.Get("Content-Type")
	name, _, err := mime.ParseMediaType(text)
	if err != nil {
		rule := "is not a media type"
		if text == "" {
			rule = "is missing"
		}
		f.add(kind, "header/content-type", rule)
		return nil, false, false
	}
	if media = declared.Get(name); media == nil {
		f.add(kind, "header/content-type", "is not declared")
		return nil, false, false
	}
	return media, name == "application/json" || strings.HasSuffix(name, "+json"), true
}

func decode(data []byte) (any, error) {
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

// validationOptions are for the parts of the library that judge a whole message.
func validationOptions(s schemas) *openapi3filter.Options {
	return &openapi3filter.Options{
		MultiError: true, SkipSettingDefaults: true, SchemaValidationOptions: s.options,
	}
}
