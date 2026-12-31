package smithy

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/awsmodel"
)

// What a client that knows the model can make of an operation. A parameter is a member of its input, with its value in the
// plain form.

// Build writes the request of a scoped operation. A parameter that is nil is left out. The request has no Base and no signature.
func (c *Codec) Build(op string, params map[string]any) (*codec.Request, error) {
	if _, scoped := c.operations[op]; !scoped {
		return nil, errors.New(op + " is not in the scope")
	}
	given := object{} // a nil map is no message
	maps.Copy(given, params)
	maps.DeleteFunc(given, func(_ string, v any) bool { return v == nil })
	whole, err := json.Marshal(given)
	if err != nil {
		return nil, err
	}
	body, wrong := c.written(c.model.Operations[op].Input, whole)
	if wrong != nil {
		return nil, errors.New(op + ": " + strings.TrimPrefix(wrong.at, "/") + " " + wrong.rule)
	}
	return &codec.Request{Method: http.MethodPost, Path: "/", Header: http.Header{"Content-Type": {c.mediaType}, target: {c.model.Name + "." + op}}, Body: body}, nil
}

// Params lists the members of the input of a scoped operation, with values to try: only what the model itself shows. A nil among
// the wrong values is a member that is left out.
func (c *Codec) Params(op string) (out []codec.Param) {
	if _, scoped := c.operations[op]; !scoped {
		return nil
	}
	members, tried := c.model.Shape(c.model.Operations[op].Input.Target).Members, c.Codec.Params(op)
	for _, name := range slices.Sorted(maps.Keys(members)) {
		p := codec.Param{Name: name}
		if i := slices.IndexFunc(tried, func(p codec.Param) bool { return p.Name == name }); i >= 0 {
			p = tried[i]
		}
		if p.In, p.Required = "body", isRequired(members[name]); p.Required {
			p.Invalid = append([]any{nil}, p.Invalid...)
		}
		out = append(out, p)
	}
	return out
}

// Needs tells whether an operation cannot be called without a member.
func (c *Codec) Needs(op string) bool {
	return slices.ContainsFunc(c.Params(op), func(p codec.Param) bool { return p.Required })
}

// Untried lists the members that Params gives no value for.
func (c *Codec) Untried(op string) (out []string) {
	for _, p := range c.Params(op) {
		if !p.Required && len(p.Valid) == 0 {
			out = append(out, "query/"+p.Name)
		}
	}
	return out
}

// Misfit says which of these parameters the model does not allow, and what it wants.
func (c *Codec) Misfit(op string, params map[string]any) (out []string) {
	req, err := c.Build(op, params)
	if err != nil {
		return []string{strings.TrimPrefix(err.Error(), op+": ")}
	}
	for _, f := range c.CheckRequest(req, c.Identify(req)) {
		if strings.HasPrefix(f.At, "/") { // the request has no signature yet
			out = append(out, strings.TrimPrefix(f.At, "/")+": "+f.Rule)
		}
	}
	return out
}

// Sent gives the value that a request has for a parameter.
func (c *Codec) Sent(op string, req *codec.Request, name string) (value any, was bool) {
	if c.model.Operations[op] == nil {
		return nil, false
	}
	v, _ := codec.Decode(c.Unseal(op, req))
	fields, _ := v.(object)
	value, was = fields[name]
	return value, was
}

// Query writes the members with a plain value as a query, in which package openapi looks for pages.
func (c *Codec) Query(op string, req *codec.Request) string {
	if _, scoped := c.operations[op]; !scoped {
		return ""
	}
	return c.asked(op, req).RawQuery
}

// Errors lists the statuses of HTTP that the errors of an operation mean, as far as one of them has a single code. A client that
// calls too often is the matter of a fault of its own.
func (c *Codec) Errors(op string) (out []int) {
	for _, id := range c.errorsOf(op) {
		means := meaning(awsmodel.Local(id), awsmodel.StatusOf(c.model.Shape(id).Traits))
		if _, err := c.codeOf(op, means); err == nil && means != http.StatusTooManyRequests {
			out = append(out, means)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Codes lists the codes with which an operation can play a status of HTTP. It is one empty code when the status alone says which
// one comes, and there is none when no error of the operation means the status.
func (c *Codec) Codes(op string, status int) (out []string) {
	if _, err := c.codeOf(op, status); err == nil {
		return []string{""}
	}
	for _, id := range c.errorsOf(op) {
		if code := awsmodel.Local(id); meaning(code, awsmodel.StatusOf(c.model.Shape(id).Traits)) == status {
			out = append(out, code)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Declares tells whether an operation can have a status, as HTTP has it.
func (c *Codec) Declares(op string, status int) bool {
	if status < http.StatusBadRequest {
		return status == http.StatusOK
	}
	_, err := c.codeOf(op, status)
	return err == nil || c.Codec.Declares(op, status)
}

// Stored gives a stored object as an answer has it: with every time as it comes back, and without what the shape does not have.
func (c *Codec) Stored(id string, v any) any {
	data, err := json.Marshal(v)
	if err != nil {
		return v
	}
	ref := awsmodel.Ref{Target: id}
	body, wrong := c.written(ref, data)
	if wrong != nil {
		return v
	}
	if data, _ = c.plain(ref, body); data == nil {
		return v
	}
	whole, err := codec.Decode(data)
	fields, isObject := whole.(object)
	if err != nil || !isObject {
		return v
	}
	members := c.model.Shape(id).Members
	maps.DeleteFunc(fields, func(name string, _ any) bool { _, has := members[name]; return !has })
	return fields
}
