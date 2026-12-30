package openapi

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// CheckResponse implements codec.Codec.
func (c *Codec) CheckResponse(req *codec.Request, m codec.Match, resp *codec.Response) []codec.Finding {
	op := c.operations[m.Op]
	if op == nil {
		return nil
	}
	f := &findings{}
	declared := response(op, resp.Status)
	switch {
	case noBody(req.Method, resp.Status):
		if len(resp.Body) > 0 {
			f.add(contract.ResBodyInvalid, "body", "must be empty")
		}
		asked := resp.Status == http.StatusNotModified && conditional(req.Header)
		if declared == nil && !asked && !c.expected(op, resp) {
			f.add(contract.ResStatusUndeclared, "status", "is not declared")
		}
	case declared != nil:
		c.checkBodyOf(f, declared, resp)
	case c.expected(op, resp):
		c.checkEnvelope(f, resp)
	default:
		f.add(contract.ResStatusUndeclared, "status", "is not declared")
	}
	if declared != nil {
		c.checkHeaders(f, declared, resp.Header)
	}
	for _, name := range c.config.RequiredResponseHeaders {
		if resp.Header.Get(name) == "" {
			f.add(contract.ResHeaderMissing, "header/"+name, "is missing")
		}
	}
	if resp.Status/100 == 2 {
		c.checkPage(f, op, req, resp)
	}
	return f.list
}

// response is what the specification declares for a status: by itself, as 4XX, or as the default.
func response(op *operation, status int) *openapi3.Response {
	responses := op.route.Operation.Responses
	code := strconv.Itoa(status)
	for _, key := range []string{code, code[:1] + "XX", "default"} {
		if ref := responses.Value(key); ref != nil && ref.Value != nil {
			return ref.Value
		}
	}
	return nil
}

func noBody(method string, status int) bool {
	return method == http.MethodHead || status == http.StatusNoContent || status == http.StatusResetContent || status == http.StatusNotModified
}

func conditional(h http.Header) bool {
	return h.Get("If-None-Match") != "" || h.Get("If-Modified-Since") != ""
}

// expected tells whether a status that the specification does not declare is known anyway: the plan
// lists it for the operation, or it is that of a fault that the scope lists. The header of a fault comes
// from the program that is being judged, so it counts only for a kind in the scope, and only with a
// status that the kind can have.
func (c *Codec) expected(op *operation, resp *codec.Response) bool {
	for _, status := range op.Errors {
		if status == resp.Status {
			return true
		}
	}
	limit := c.config.RateLimit
	switch resp.Header.Get(contract.FaultHeader) {
	case "rate-limit":
		return c.faults[contract.FaultRateLimit] && limit != nil && resp.Status == limit.Status
	case "secondary-rate-limit":
		return c.faults[contract.FaultRateLimit] && limit != nil && limit.Secondary != nil && resp.Status == limit.Secondary.Status
	case "server-error":
		return c.faults[contract.FaultServerError] && resp.Status >= 500 && resp.Status <= 599
	}
	return false
}

func (c *Codec) checkBodyOf(f *findings, declared *openapi3.Response, resp *codec.Response) {
	if len(declared.Content) == 0 {
		if len(resp.Body) > 0 {
			f.add(contract.ResBodyInvalid, "body", "the answer has no body in the specification")
		}
		return
	}
	media, isJSON, ok := f.media(contract.ResContentType, resp.Header, declared.Content)
	if !ok || !isJSON || media.Schema == nil {
		return
	}
	if resp.Status >= 400 && c.envelope != nil && media.Schema.Ref == c.form.Schema {
		c.checkEnvelope(f, resp)
		return
	}
	value, err := decode(resp.Body)
	if err != nil {
		f.add(contract.ResBodyInvalid, "body", "is not JSON")
		return
	}
	c.schemas.check(f, media.Schema.Value, value, asResponse, contract.ResBodyInvalid, contract.ResFieldUndeclared)
}

// checkEnvelope compares an error with the form of the vendor's errors: the schema, and the fields that
// every error has. The schema alone is not enough, because a vendor can declare none of them required.
func (c *Codec) checkEnvelope(f *findings, resp *codec.Response) {
	if c.envelope == nil {
		return
	}
	value, err := decode(resp.Body)
	if err != nil {
		f.add(contract.ResErrorEnvelope, "body", "is not JSON")
		return
	}
	broken := &findings{}
	c.schemas.check(broken, c.envelope, value, asResponse, contract.ResBodyInvalid, contract.ResFieldUndeclared)
	for _, b := range broken.list {
		f.add(contract.ResErrorEnvelope, b.At, b.Rule)
	}
	f.wants(c.form.Template, value, "")
}

// wants looks for everything that the template of an error has: its fields, and something in its lists.
func (f *findings) wants(template, value any, at string) {
	switch template := template.(type) {
	case map[string]any:
		fields, _ := value.(map[string]any)
		for _, name := range sortedKeys(template) {
			if field, there := fields[name]; there {
				f.wants(template[name], field, at+"/"+name)
			} else {
				f.add(contract.ResErrorEnvelope, at+"/"+name, "is missing")
			}
		}
	case []any:
		if list, _ := value.([]any); len(template) > 0 && len(list) == 0 {
			f.add(contract.ResErrorEnvelope, strings.TrimSuffix("body"+at, "/"), "has no item")
		} else if len(template) > 0 {
			f.wants(template[0], list[0], at+"/0")
		}
	}
}

func (c *Codec) checkHeaders(f *findings, declared *openapi3.Response, h http.Header) {
	for _, name := range sortedKeys(declared.Headers) {
		if ref := declared.Headers[name]; ref.Value != nil && ref.Value.Required && h.Get(name) == "" {
			f.add(contract.ResHeaderMissing, "header/"+name, "is missing")
		}
	}
}
