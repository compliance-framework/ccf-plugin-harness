// Package smithy judges the exchanges of a service of AWS by its Smithy model.
//
// A message has one plain form, which handlers, scenarios and reports have: objects of JSON with the names of the model, a
// time as RFC 3339 has it and bytes in base64. Each protocol of AWS writes that form in its own way, and wire.go turns one
// into the other. What the model says of the plain form is said in OpenAPI's words, see describe.go, so that package openapi
// judges it as it judges any other API.
package smithy

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/awsmodel"
	"github.com/compliance-framework/ccf-plugin-harness/internal/sigv4"
)

// Codec implements codec.Codec for one service. What it has from the one of OpenAPI is about the plain form.
type Codec struct {
	*openapi.Codec
	model      *awsmodel.Model
	index      *contract.Index
	operations map[string]contract.ScopeOperation
	faults     map[string]bool
	required   []string // headers of every answer
	signed     bool     // the scope has the auth sigv4
	mediaType  string
}

var (
	_ codec.Codec     = (*Codec)(nil)
	_ codec.Viewer    = (*Codec)(nil)
	_ codec.Sealer    = (*Codec)(nil)
	_ codec.Teller    = (*Codec)(nil)
	_ codec.Namer     = (*Codec)(nil)
	_ codec.Pager     = (*Codec)(nil)
	_ codec.Selector  = (*Codec)(nil)
	_ codec.Explainer = (*Codec)(nil)
)

// mediaTypes are those of the protocols that the harness has.
var mediaTypes = map[string]string{"awsJson1_0": "application/x-amz-json-1.0", "awsJson1_1": "application/x-amz-json-1.1"}

const target = "X-Amz-Target"

// New makes the codec of a specification.
func New(folder *contract.Folder, id string) (*Codec, error) {
	spec := folder.Specs[id]
	if spec == nil || spec.Format != contract.FormatSmithy {
		return nil, fmt.Errorf("%s is no Smithy model of the folder", id)
	}
	model, err := awsmodel.Read(spec.SubsetData)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", spec.Subset.Path, err)
	}
	c := &Codec{model: model, index: spec.Index, operations: map[string]contract.ScopeOperation{}, faults: map[string]bool{}, required: folder.Config.RequiredResponseHeaders, signed: folder.SignIn.Has(contract.AuthSigV4), mediaType: mediaTypes[model.Protocol]}
	if c.mediaType == "" {
		return nil, fmt.Errorf("%s: %w", spec.Subset.Path, contract.NotBuilt("the protocol "+model.Protocol+" of AWS"))
	}
	for _, op := range folder.Scope.Operations {
		if op.Spec != id {
			continue
		}
		if model.Operations[op.ID] == nil {
			return nil, fmt.Errorf("%s: does not have %s, which is in the scope: run harness spec pin", spec.Subset.Path, op.ID)
		}
		c.operations[op.ID] = op
	}
	for _, fault := range folder.Scope.Faults {
		c.faults[fault] = true
	}
	plain, err := c.describe(folder, id)
	if err == nil {
		c.Codec, err = openapi.New(plain, id)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", spec.Subset.Path, err)
	}
	return c, nil
}

// Identify implements codec.Codec. Every operation has the same address, and a header names it.
func (c *Codec) Identify(req *codec.Request) codec.Match {
	service, op, _ := strings.Cut(req.Header.Get(target), ".")
	if _, known := c.index.Operation(op); !known || service != c.model.Name || req.Method != http.MethodPost || req.Path != "/" {
		return codec.Match{}
	}
	if _, scoped := c.operations[op]; !scoped {
		return codec.Match{Op: op, Path: "/", Status: codec.Unscoped}
	}
	m := c.Codec.Identify(c.asked(op, req))
	m.Path = "/"
	return m
}

// WhyUnknown implements codec.Explainer.
func (c *Codec) WhyUnknown(req *codec.Request) string {
	service, op, _ := strings.Cut(req.Header.Get(target), ".")
	_, known := c.index.Operation(op)
	switch {
	case service+op == "":
		return "it has no header " + target + ", which names the operation"
	case service != c.model.Name:
		return "its header " + target + " names another service than " + c.model.Name
	case !known:
		return "its header " + target + " names an operation that the model of " + c.model.Name + " does not have"
	}
	return "an operation of " + c.model.Name + " is a POST to /"
}

// CheckRequest implements codec.Codec.
func (c *Codec) CheckRequest(req *codec.Request, m codec.Match) []codec.Finding {
	if _, scoped := c.operations[m.Op]; !scoped {
		return nil
	}
	var list []codec.Finding
	if c.signed {
		list = c.checkSignature(req.Header)
	}
	if !c.is(req.Header) {
		return append(list, codec.Finding{Kind: contract.ReqContentType, At: "header/content-type", Rule: "is not " + c.mediaType})
	}
	body, wrong := c.plain(c.model.Operations[m.Op].Input, req.Body)
	for _, one := range wrong {
		list = append(list, codec.Finding{Kind: contract.ReqBodyInvalid, At: one.at, Rule: one.rule})
	}
	if body == nil {
		return list
	}
	asked := *c.asked(m.Op, req)
	asked.RawQuery, asked.Body = "", body
	for _, f := range c.Codec.CheckRequest(&asked, c.Codec.Identify(&asked)) {
		if !strings.HasPrefix(f.At, "query/") { // they stand in the body, whose schema has them too
			list = append(list, f)
		}
	}
	return list
}

// checkSignature judges the form of a signature. Whether the right key made it only the emulator can tell. A request without
// one is the matter of the check of every sign-in.
func (c *Codec) checkSignature(h http.Header) []codec.Finding {
	list := codec.CheckSignature(h)
	if s, err := sigv4.Parse(h); err == nil && s.Service != c.model.Signing {
		list = append(list, codec.Finding{Kind: contract.ReqAuthShape, At: codec.At("Authorization"), Rule: "is signed for another service than " + c.model.Signing})
	}
	return list
}

func (c *Codec) is(h http.Header) bool {
	name, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	return err == nil && name == c.mediaType
}

// CheckResponse implements codec.Codec.
func (c *Codec) CheckResponse(req *codec.Request, m codec.Match, resp *codec.Response) []codec.Finding {
	op, scoped := c.operations[m.Op]
	if !scoped {
		return nil
	}
	var list []codec.Finding
	add := func(kind, at, rule string) { list = append(list, codec.Finding{Kind: kind, At: at, Rule: rule}) }
	if !c.is(resp.Header) {
		add(contract.ResContentType, "header/content-type", "is not "+c.mediaType)
		return list
	}
	if resp.Status >= http.StatusBadRequest {
		for _, name := range c.required {
			if resp.Header.Get(name) == "" {
				add(contract.ResHeaderMissing, "header/"+name, "is missing")
			}
		}
		return append(list, c.checkError(op, resp)...)
	}
	body, wrong := c.plain(c.model.Operations[m.Op].Output, resp.Body)
	for _, one := range wrong {
		add(contract.ResBodyInvalid, one.at, one.rule)
	}
	if body == nil {
		return list
	}
	return append(list, c.Codec.CheckResponse(c.asked(m.Op, req), m, answered(resp, body))...)
}

// asked is a request as the description in OpenAPI has it: a path for each operation, the members with a plain value in the
// query, where package openapi looks for pages, and the others in the body.
func (c *Codec) asked(op string, req *codec.Request) *codec.Request {
	out := &codec.Request{Method: http.MethodPost, Base: req.Base, Path: "/" + op, Header: http.Header{"Content-Type": {"application/json"}}}
	body, _ := c.plain(c.model.Operations[op].Input, req.Body)
	var fields map[string]any
	if v, err := codec.Decode(body); err == nil {
		fields, _ = v.(map[string]any)
	}
	out.RawQuery, out.Body = c.split(op, fields)
	return out
}

// answered is an answer with its body in the plain form.
func answered(resp *codec.Response, body []byte) *codec.Response {
	out := *resp
	out.Header = resp.Header.Clone()
	out.Header.Set("Content-Type", "application/json")
	out.Body = body
	return &out
}

// answer reads a good answer; nil when it is none.
func (c *Codec) answer(op string, resp *codec.Response) *codec.Response {
	shape := c.model.Operations[op]
	if shape == nil || resp.Status/100 != 2 {
		return nil
	}
	if body, _ := c.plain(shape.Output, resp.Body); body != nil {
		return answered(resp, body)
	}
	return nil
}

// Fields implements codec.Teller.
func (c *Codec) Fields(op string, resp *codec.Response) (has, lacks []string) {
	if good := c.answer(op, resp); good != nil {
		return c.Codec.Fields(op, good)
	}
	return nil, nil
}

// More implements codec.Pager.
func (c *Codec) More(op string, req *codec.Request, resp *codec.Response) (more, told bool) {
	if good := c.answer(op, resp); good != nil {
		return c.Codec.More(op, c.asked(op, req), good)
	}
	return false, false
}

// Next implements codec.Pager.
func (c *Codec) Next(op string, req *codec.Request, resp *codec.Response) []string {
	if good := c.answer(op, resp); good != nil {
		return c.Codec.Next(op, c.asked(op, req), good)
	}
	return nil
}

// Build writes the request of a scoped operation, with values in the plain form. It has no Base and no signature.
func (c *Codec) Build(op string, params map[string]any) (*codec.Request, error) {
	if _, err := c.Codec.Build(op, params); err != nil {
		return nil, err
	}
	whole, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	body, wrong := c.written(c.model.Operations[op].Input, whole)
	if wrong != nil {
		return nil, errors.New(op + ": " + wrong.at + ": " + wrong.rule)
	}
	return &codec.Request{Method: http.MethodPost, Path: "/", Header: http.Header{"Content-Type": {c.mediaType}, target: {c.model.Name + "." + op}}, Body: body}, nil
}

// View implements codec.Viewer. The status is what HTTP has for the error, see Meaning.
func (c *Codec) View(op string, req *codec.Request, resp *codec.Response) (*codec.Request, *codec.Response) {
	seen := *req
	shape := c.model.Operations[op]
	if shape != nil {
		if body, _ := c.plain(shape.Input, req.Body); body != nil {
			seen.Body = body
		}
	}
	if !json.Valid(seen.Body) {
		seen.Body = nil
	}
	if resp == nil {
		return &seen, nil
	}
	out := answered(resp, resp.Body)
	if good := c.answer(op, resp); good != nil {
		out = good
	}
	if !json.Valid(out.Body) {
		out.Body = nil
	}
	out.Status = c.Meaning(resp)
	return &seen, out
}

// Names implements codec.Namer.
func (c *Codec) Names(op string, status int) map[string]bool {
	if status < http.StatusBadRequest {
		return c.Codec.Names(op, status)
	}
	out := map[string]bool{codeField: true, "message": true, "Message": true}
	for _, id := range c.errorsOf(op) {
		for name := range c.model.Shape(id).Members {
			out[name] = true
		}
	}
	return out
}

// Selects implements codec.Selector. A member of a structure in the request has the name of that one before it, such as
// imageId.imageTag.
func (c *Codec) Selects(op, name string) (has []string, ok bool) {
	if _, scoped := c.operations[op]; !scoped {
		return nil, false
	}
	has = c.selectable(c.model.Operations[op].Input.Target, "", 0)
	return has, slices.Contains(has, name)
}

const deepest = 3 // names in a parameter of a fault

func (c *Codec) selectable(id, before string, depth int) (out []string) {
	for name, ref := range c.model.Shape(id).Members {
		s := c.model.Shape(ref.Target)
		of := s
		if s.Type == "list" || s.Type == "set" {
			of = c.model.Shape(s.Member.Target)
		}
		switch {
		case isPlain(of.Type):
			out = append(out, before+name)
		case s.Type == "structure" && depth < deepest-1:
			out = append(out, c.selectable(ref.Target, before+name+".", depth+1)...)
		}
	}
	slices.Sort(out)
	return out
}

// Fits implements codec.Selector.
func (c *Codec) Fits(op string, req *codec.Request, _ codec.Match, want map[string]string) bool {
	if _, scoped := c.operations[op]; !scoped {
		return false
	}
	body, _ := c.plain(c.model.Operations[op].Input, req.Body)
	whole, err := codec.Decode(body)
	if err != nil {
		return false
	}
	for name, value := range want {
		v := whole
		for step := range strings.SplitSeq(name, ".") {
			fields, _ := v.(map[string]any)
			v = fields[step]
		}
		if !slices.Contains(codec.Texts(v), value) {
			return false
		}
	}
	return true
}

// HasSchema tells whether the model has a structure with this id, such as com.amazonaws.acm#CertificateDetail.
func (c *Codec) HasSchema(id string) bool {
	return c.model.Shapes[id] != nil && c.Codec.HasSchema(component(id))
}

// CheckObject lists what breaks a shape in an object that is stored.
func (c *Codec) CheckObject(id string, object map[string]any, own []string) []codec.Finding {
	return c.Codec.CheckObject(component(id), object, own)
}

// IsText tells whether a shape has a text at a path of members.
func (c *Codec) IsText(id string, path []string) bool { return c.Codec.IsText(component(id), path) }

// PlaceOf finds the member of an operation's answer that is an object with a shape.
func (c *Codec) PlaceOf(op string, status int, id string) string {
	return c.Codec.PlaceOf(op, status, component(id))
}

// Signing is what a signature calls the service.
func (c *Codec) Signing() string { return c.model.Signing }
