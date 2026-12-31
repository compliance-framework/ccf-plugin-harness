package openapi

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func (c *Codec) checkParameters(f *findings, op *operation, req *codec.Request, m codec.Match) {
	query, err := url.ParseQuery(req.RawQuery)
	if err != nil {
		f.add(contract.ReqParamInvalid, "query", "is not encoded as a query")
	}
	input := &openapi3filter.RequestValidationInput{
		// A copy: the library must not change what is sent on.
		Request:    &http.Request{Method: req.Method, URL: &url.URL{Path: req.Path, RawQuery: req.RawQuery}, Header: req.Header.Clone()},
		PathParams: m.Params, QueryParams: query, Route: op.route, Options: validationOptions(c.schemas),
	}
	for _, p := range op.params {
		err := openapi3filter.ValidateParameter(noContext, input, p)
		at := p.In + "/" + p.Name
		switch {
		case err == nil:
		case errors.Is(err, openapi3filter.ErrInvalidRequired):
			kind := contract.ReqParamMissing
			if p.In == openapi3.ParameterInHeader {
				kind = contract.ReqHeaderMissing
			}
			f.add(kind, at, "is missing")
		case errors.Is(err, openapi3filter.ErrInvalidEmptyValue):
			f.add(contract.ReqParamInvalid, at, "is empty")
		default:
			f.parameterErrors(at, err)
		}
	}
	for _, name := range sortedKeys(query) {
		if !op.undeclared[name] && !codec.TakesParam(c.signIn, op.ID, name) && !slices.ContainsFunc(op.params, func(p *openapi3.Parameter) bool { return names(p, name) }) {
			f.add(contract.ReqParamUndeclared, "query/"+name, "is not declared")
		}
	}
}

// names tells whether a key of the query belongs to a parameter. An object is spread over several keys:
// filter[state] for the style deepObject, and its properties by themselves for an exploded form.
func names(p *openapi3.Parameter, key string) bool {
	if p.In != openapi3.ParameterInQuery {
		return false
	}
	if p.Schema == nil || p.Schema.Value == nil || !p.Schema.Value.Type.Is("object") {
		return key == p.Name
	}
	method, err := p.SerializationMethod()
	if err != nil {
		return key == p.Name
	}
	switch {
	case method.Style == openapi3.SerializationDeepObject:
		return strings.HasPrefix(key, p.Name+"[")
	case method.Style == openapi3.SerializationForm && method.Explode:
		schema := p.Schema.Value
		open := schema.AdditionalProperties.Schema != nil || schema.AdditionalProperties.Has != nil && *schema.AdditionalProperties.Has
		return schema.Properties[key] != nil || open
	}
	return key == p.Name
}

// checkSlash tells of a slash at the end of the path that the specification does not have there, or that is missing: a
// vendor can answer such a call with an error, or lead it somewhere else.
func (f *findings) checkSlash(op *operation, path string) {
	declared := op.path
	if op.anySlash || slashAtEnd(declared) == slashAtEnd(path) || declared == "/" {
		return
	}
	if last := declared[strings.LastIndex(declared, "/")+1:]; slices.Contains(op.multi, strings.Trim(last, "{}")) {
		return // the value of the parameter can end with one
	}
	f.add(contract.ReqParamInvalid, "path", "has "+map[bool]string{true: "a slash at its end", false: "no slash at its end"}[slashAtEnd(path) != ""]+", and the declared path is "+declared)
}
