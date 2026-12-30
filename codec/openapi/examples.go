package openapi

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// What a client that knows the specification can make of it: requests, right and wrong ones.

// Param is a parameter of an operation, with values to try. Only what the specification itself shows is tried: a
// text, a cursor or an id that is made up names nothing, and a right emulator refuses it.
type Param struct {
	Name, In string
	Required bool
	Valid    []any // every value of an enum, or the bounds, or the default; empty when its schema shows none
	Invalid  []any // each breaks the schema; empty when it takes every text
}

// Params lists the parameters of a scoped operation, but for its headers and cookies.
func (c *Codec) Params(id string) []Param {
	op := c.operations[id]
	if op == nil {
		return nil
	}
	var out []Param
	for _, p := range op.params {
		if p.In != openapi3.ParameterInPath && p.In != openapi3.ParameterInQuery {
			continue
		}
		param := Param{Name: p.Name, In: p.In, Required: p.Required}
		if p.Schema != nil && p.Schema.Value != nil {
			s := p.Schema.Value
			param.Valid, param.Invalid = c.values(op, p, s)
		}
		out = append(out, param)
	}
	return out
}

// Needs tells whether an operation cannot be called without a parameter or a body.
func (c *Codec) Needs(id string) bool {
	op := c.operations[id]
	if op == nil {
		return false
	}
	body := op.route.Operation.RequestBody
	return body != nil && body.Value != nil && body.Value.Required || slices.ContainsFunc(op.params, func(p *openapi3.Parameter) bool { return p.Required })
}

// Untried lists what an operation can be asked with and Params gives no value for: optional parameters whose
// schema shows none, those in a header or a cookie, and the body.
func (c *Codec) Untried(id string) []string {
	op := c.operations[id]
	if op == nil {
		return nil
	}
	var out []string
	for _, p := range op.params {
		if p.Required {
			continue
		}
		var valid []any
		if p.Schema != nil && p.Schema.Value != nil && p.In == openapi3.ParameterInQuery {
			valid, _ = c.values(op, p, p.Schema.Value)
		}
		if len(valid) == 0 {
			out = append(out, p.In+"/"+p.Name)
		}
	}
	if op.route.Operation.RequestBody != nil {
		out = append(out, "body")
	}
	slices.Sort(out)
	return out
}

// values gives some values for a parameter: what the check of a request takes, and what it refuses, once it is
// written into an address. A list with an empty text in it, which some specifications have as the default, fits its
// schema, and there it is a parameter without a value.
func (c *Codec) values(op *operation, p *openapi3.Parameter, s *openapi3.Schema) (valid, invalid []any) {
	taken := func(v any) bool {
		input := &openapi3filter.RequestValidationInput{Request: &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/"}, Header: http.Header{}},
			PathParams: map[string]string{}, QueryParams: url.Values{}, Route: op.route, Options: validationOptions(c.schemas)}
		if p.In == openapi3.ParameterInPath {
			input.PathParams[p.Name] = asText(v)
			return asText(v) != "" && openapi3filter.ValidateParameter(noContext, input, p) == nil
		}
		input.QueryParams[p.Name] = queryValues(p, v)
		input.Request.URL.RawQuery = input.QueryParams.Encode()
		return !slices.Contains(input.QueryParams[p.Name], "") && openapi3filter.ValidateParameter(noContext, input, p) == nil
	}
	valid, invalid = values(s)
	return slices.DeleteFunc(valid, func(v any) bool { return !taken(v) }), slices.DeleteFunc(invalid, taken)
}

const notAValue = "not-a-value"

// values gives some that a schema takes and some that it does not. Each was held against the schema: limits
// come in more forms than anybody would think of here.
func values(s *openapi3.Schema) (valid, invalid []any) {
	if s.Type.Is(openapi3.TypeArray) && s.Items != nil && s.Items.Value != nil {
		items, wrong := values(s.Items.Value)
		for _, v := range items {
			valid = append(valid, []any{v})
		}
		for _, v := range wrong {
			invalid = append(invalid, []any{v})
		}
	} else {
		valid, invalid = candidates(s)
	}
	// A null cannot be written in an address.
	valid = slices.DeleteFunc(slices.Clone(valid), func(v any) bool { return v == nil || s.VisitJSON(v) != nil })
	invalid = slices.DeleteFunc(invalid, func(v any) bool { return s.VisitJSON(v) == nil })
	return valid, invalid
}

func candidates(s *openapi3.Schema) (valid, invalid []any) {
	switch {
	case len(s.Enum) > 0:
		return s.Enum, []any{notAValue}
	case s.Type.Is(openapi3.TypeBoolean):
		return []any{true, false}, []any{notAValue}
	case s.Type.Is(openapi3.TypeInteger) || s.Type.Is(openapi3.TypeNumber):
		return numbers(s)
	case s.Type.Is(openapi3.TypeString):
		if s.MaxLength != nil {
			invalid = append(invalid, strings.Repeat("x", int(*s.MaxLength)+1))
		}
		switch {
		case s.Default != nil:
			return []any{s.Default}, invalid
		case s.Format == "date-time":
			return []any{"2026-01-15T12:00:00Z"}, invalid
		case s.Format == "date":
			return []any{"2026-01-15"}, invalid
		}
		return nil, invalid
	}
	return nil, nil
}

// numbers gives the smallest and the largest that a schema takes, or else its default.
func numbers(s *openapi3.Schema) (valid, invalid []any) {
	step := 1.0
	if s.MultipleOf != nil && *s.MultipleOf > 0 {
		step = *s.MultipleOf
	}
	limit := func(bound *float64, exclusive openapi3.ExclusiveBound, inside float64) {
		for _, b := range []*float64{bound, exclusive.Value} {
			if b == nil || math.Abs(*b) >= 1<<53 { // the reader of the specification rounds a larger one, and so it can lie outside
				continue
			}
			whole := math.Round(*b/step) * step
			for _, v := range []float64{*b, whole, whole + inside*step, whole + 2*inside*step} {
				if s.VisitJSON(v) == nil {
					valid = append(valid, v)
					break
				}
			}
			invalid = append(invalid, *b-inside*step)
		}
	}
	invalid = []any{notAValue}
	limit(s.Min, s.ExclusiveMin, 1)
	limit(s.Max, s.ExclusiveMax, -1)
	if len(valid) > 0 {
		return valid, invalid
	}
	if s.Default != nil {
		valid = []any{s.Default}
	}
	return valid, invalid
}

// Misfit says which of these parameters of the path and the query the specification does not allow, and what it wants.
func (c *Codec) Misfit(id string, params map[string]any) []string {
	req, err := c.Build(id, params)
	if err != nil {
		return nil // the case says it
	}
	m, f, op := c.Identify(req), &findings{}, c.operations[id]
	if m.Op != id {
		return nil
	}
	c.checkParameters(f, op, req, m)
	var out []string
	for _, one := range f.list {
		in, name, _ := strings.Cut(one.At, "/")
		i := slices.IndexFunc(op.params, func(p *openapi3.Parameter) bool { return p.In == in && p.Name == name })
		broken, _, _ := strings.Cut(one.Rule, ":")
		if _, given := params[name]; one.Kind == contract.ReqParamInvalid && i >= 0 && given {
			out = append(out, name+" "+wants(op.params[i].Schema, broken))
		}
	}
	return out
}

// wants says what a rule of a schema asks for.
func wants(ref *openapi3.SchemaRef, rule string) string {
	if ref == nil || ref.Value == nil {
		return "breaks the rule " + rule
	}
	switch s := ref.Value; {
	case rule == "minLength":
		return fmt.Sprintf("needs at least %d characters", s.MinLength)
	case rule == "maxLength" && s.MaxLength != nil:
		return fmt.Sprintf("can have %d characters", *s.MaxLength)
	case rule == "minimum" && s.Min != nil:
		return fmt.Sprintf("is at least %v", *s.Min)
	case rule == "maximum" && s.Max != nil:
		return fmt.Sprintf("is at most %v", *s.Max)
	case rule == "enum":
		return fmt.Sprintf("is one of %v", s.Enum)
	case rule == "pattern":
		return "has to fit " + s.Pattern
	case rule == "type" && s.Type != nil:
		return "is of the type " + strings.Join(s.Type.Slice(), " or ")
	}
	return "breaks the rule " + rule
}

// Build writes the request of a scoped operation. A name that is none of its parameters is a field of the
// body. The request has no Base and no credential.
func (c *Codec) Build(id string, params map[string]any) (*codec.Request, error) {
	op := c.operations[id]
	if op == nil {
		return nil, fmt.Errorf("%s is not in the scope", id)
	}
	req := &codec.Request{Method: op.route.Method, Path: op.path, Header: http.Header{}}
	query, used := url.Values{}, map[string]bool{}
	for _, p := range op.params {
		value, given := params[p.Name]
		used[p.Name] = given
		if !given {
			if p.Required {
				return nil, fmt.Errorf("%s: the parameter %s has no value", id, p.Name)
			}
			continue
		}
		switch p.In {
		case openapi3.ParameterInPath:
			parts := []string{asText(value)}
			if slices.Contains(op.multi, p.Name) {
				parts = strings.Split(parts[0], "/")
			}
			for i := range parts {
				parts[i] = url.PathEscape(parts[i])
			}
			req.Path = strings.ReplaceAll(req.Path, "{"+p.Name+"}", strings.Join(parts, "/"))
		case openapi3.ParameterInQuery:
			query[p.Name] = queryValues(p, value)
		case openapi3.ParameterInHeader:
			req.Header.Set(p.Name, asText(value))
		}
	}
	body := map[string]any{}
	for name, value := range params {
		if _, known := used[name]; !known {
			body[name] = value
		}
	}
	req.RawQuery = query.Encode()
	if len(body) == 0 {
		return req, nil
	}
	if op.route.Operation.RequestBody == nil {
		return nil, fmt.Errorf("%s has no parameter %s and no body", id, sortedKeys(body)[0])
	}
	data, err := json.Marshal(body)
	req.Body = data
	req.Header.Set("Content-Type", "application/json")
	return req, err
}

func asText(v any) string {
	if f, ok := v.(float64); ok {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

// queryValues writes a value for the query, where a list comes as several values or as one with commas.
func queryValues(p *openapi3.Parameter, value any) []string {
	list, ok := value.([]any)
	if !ok {
		return []string{asText(value)}
	}
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = asText(v)
	}
	if method, err := p.SerializationMethod(); err == nil && !method.Explode {
		return []string{strings.Join(out, ",")}
	}
	return out
}
