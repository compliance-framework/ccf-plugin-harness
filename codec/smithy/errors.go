package smithy

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/awsmodel"
)

// codeField is where awsJson has the code of an error.
const codeField = "__type"

// The codes that every service can answer with, whatever its model says.
const (
	AccessDenied     = "AccessDeniedException"
	Throttled        = "ThrottlingException"
	NoSignature      = "MissingAuthenticationTokenException"
	UnknownKey       = "UnrecognizedClientException"
	WrongSignature   = "InvalidSignatureException"
	BrokenSignature  = "IncompleteSignatureException"
	invalid          = "ValidationException"
	internalFailure  = "InternalFailure"
	unavailable      = "ServiceUnavailable"
	unknownOperation = "UnknownOperationException"
)

// common has, by code, the status that awsJson sends and the one that says in HTTP what it means. A service with awsJson
// sends 400 for nearly everything that a client did wrong, and AWS's documentation has the other one:
// https://docs.aws.amazon.com/acm/latest/APIReference/CommonErrors.html
var common = map[string]struct{ sent, means int }{
	AccessDenied:                     {400, 403},
	"NotAuthorized":                  {400, 403},
	"OptInRequired":                  {400, 403},
	Throttled:                        {400, 429},
	NoSignature:                      {400, 401},
	UnknownKey:                       {400, 401},
	WrongSignature:                   {400, 401},
	BrokenSignature:                  {400, 401},
	"ExpiredTokenException":          {400, 401},
	unknownOperation:                 {400, 404},
	invalid:                          {400, 400},
	"SerializationException":         {400, 400},
	"RequestEntityTooLargeException": {413, 413},
	internalFailure:                  {500, 500},
	unavailable:                      {503, 503},
}

// errorsOf lists the errors that the model has for an operation, those of the whole service last.
func (c *Codec) errorsOf(op string) (out []string) {
	if shape := c.model.Operations[op]; shape != nil {
		for _, ref := range slices.Concat(shape.Errors, c.model.Errors) {
			out = append(out, ref.Target)
		}
	}
	return out
}

// named finds the error of an operation by its code; empty when the model does not have it.
func (c *Codec) named(op, code string) string {
	list := c.errorsOf(op)
	if i := slices.IndexFunc(list, func(id string) bool { return awsmodel.Local(id) == code }); i >= 0 {
		return list[i]
	}
	return ""
}

// Error finds the code and the status that AWS sends for an error of an operation. status is what HTTP has for it, such as 403
// for a refusal, or what AWS sends. Without a code it is the one that the operation has for the status.
func (c *Codec) Error(op string, status int, code string) (string, int, error) {
	if code == "" {
		var err error
		if code, err = c.codeOf(op, status); err != nil {
			return "", 0, err
		}
		status = 0
	}
	sent, means := common[code].sent, common[code].means
	if id := c.named(op, code); id != "" {
		sent = awsmodel.StatusOf(c.model.Shape(id).Traits)
		means = meaning(code, sent)
	}
	switch {
	case sent == 0:
		return "", 0, fmt.Errorf("the model has no error with this code for %s, and it is none that every service has; it has %s", op, strings.Join(c.codes(op), ", "))
	case status != 0 && status != sent && status != means:
		return "", 0, fmt.Errorf("%s has the status %d, and not %d", code, sent, status)
	}
	return code, sent, nil
}

func (c *Codec) codes(op string) (out []string) {
	for _, id := range c.errorsOf(op) {
		out = append(out, awsmodel.Local(id))
	}
	for code := range common {
		out = append(out, code)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// codeOf gives the code that an operation has for a status of HTTP.
func (c *Codec) codeOf(op string, status int) (string, error) {
	first := func(codes ...string) string {
		for _, code := range codes {
			if c.named(op, code) != "" {
				return code
			}
		}
		return ""
	}
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return cmp.Or(first(invalid, "InvalidParameterException"), invalid), nil
	case http.StatusUnauthorized:
		return UnknownKey, nil
	case http.StatusForbidden:
		return AccessDenied, nil
	case http.StatusTooManyRequests:
		return Throttled, nil
	case http.StatusRequestEntityTooLarge:
		return "RequestEntityTooLargeException", nil
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return unavailable, nil
	case http.StatusNotFound:
		if c.model.Operations[op] == nil {
			return unknownOperation, nil
		}
		var missing []string
		for _, id := range c.errorsOf(op) {
			if code := awsmodel.Local(id); meaning(code, 0) == http.StatusNotFound {
				missing = append(missing, code)
			}
		}
		slices.Sort(missing)
		if missing = slices.Compact(missing); len(missing) == 1 {
			return missing[0], nil
		} else if len(missing) == 0 {
			return "", fmt.Errorf("the model has no error of %s for something that is not there", op)
		}
		return "", fmt.Errorf("%s has several errors for something that is not there, so the code has to say which: %s", op, strings.Join(missing, ", "))
	}
	if status >= http.StatusInternalServerError {
		return internalFailure, nil
	}
	return "", fmt.Errorf("nothing says which code of AWS has the status %d", status)
}

// meaning is the status that HTTP has for an error with a code. AWS names an error for something that is not there
// ResourceNotFoundException, NoSuchThing or the like.
func meaning(code string, sent int) int {
	if known, ok := common[code]; ok {
		return known.means
	}
	if strings.HasSuffix(strings.TrimSuffix(code, "Exception"), "NotFound") || strings.HasPrefix(code, "NoSuch") {
		return http.StatusNotFound
	}
	return sent
}

// Meaning is the status that HTTP has for what an answer says. The one that awsJson sends does not tell a refusal from a
// mistake in the request, and reports have to.
func (c *Codec) Meaning(resp *codec.Response) int {
	if resp.Status < http.StatusBadRequest {
		return resp.Status
	}
	return meaning(codeIn(resp), resp.Status)
}

// codeIn reads the code of an error as AWS's clients do: from a header, or from the body, without the namespace before it and
// the address after it.
func codeIn(resp *codec.Response) string {
	code := resp.Header.Get("X-Amzn-Errortype")
	if code == "" {
		var body map[string]any
		_ = json.Unmarshal(resp.Body, &body)
		code, _ = body[codeField].(string)
	}
	code, _, _ = strings.Cut(code, ":")
	return code[strings.LastIndex(code, "#")+1:]
}

func (c *Codec) checkError(op contract.ScopeOperation, resp *codec.Response) (list []codec.Finding) {
	envelope := func(at, rule string) {
		list = append(list, codec.Finding{Kind: contract.ResErrorEnvelope, At: at, Rule: rule})
	}
	v, err := codec.Decode(resp.Body)
	body, isObject := v.(object)
	if err != nil || !isObject {
		envelope("body", "is no object of JSON")
		return list
	}
	code := codeIn(resp)
	if code == "" {
		envelope("/"+codeField, "is missing: it has the code of the error")
		return list
	}
	if _, sent, err := c.Error(op.ID, 0, code); err != nil {
		list = append(list, codec.Finding{Kind: contract.ResStatusUndeclared, At: "/" + codeField, Rule: "is no error of the operation in the model, and none that every service has"})
		return list
	} else if sent != resp.Status {
		list = append(list, codec.Finding{Kind: contract.ResStatusUndeclared, At: "status", Rule: fmt.Sprintf("is not %d, which the error has", sent)})
	}
	id := c.named(op.ID, code)
	if id == "" {
		if text, _ := cmp.Or(body["message"], body["Message"]).(string); text == "" {
			envelope("/message", "is missing")
		}
		return list
	}
	delete(body, codeField)
	data, _ := json.Marshal(body) // it came from JSON
	data, _ = c.plain(awsmodel.Ref{Target: id}, data)
	whole, _ := codec.Decode(data)
	fields, _ := whole.(object)
	for _, f := range c.CheckObject(id, fields, nil) {
		envelope(f.At, f.Rule)
	}
	return list
}

// Unseal implements codec.Sealer.
func (c *Codec) Unseal(op string, req *codec.Request) []byte {
	shape := c.model.Operations[op]
	if shape == nil {
		return nil
	}
	body, _ := c.plain(shape.Input, req.Body)
	return body
}

// Seal implements codec.Sealer. more has the message of an error, its code when somebody named one, and under members what
// else it has. It writes an error also for a call of which nobody knows the operation.
func (c *Codec) Seal(op string, _ *codec.Request, status int, messages []any, more map[string]any) (*codec.Response, error) {
	resp := &codec.Response{Status: status, Header: http.Header{"Content-Type": {c.mediaType}}}
	if status >= http.StatusBadRequest {
		message, _ := more["message"].(string)
		code, _ := more["code"].(string)
		code, sent, err := c.Error(op, status, code)
		if err != nil {
			return nil, err
		}
		members, _ := more["members"].(map[string]any)
		resp.Status = sent
		resp.Body, err = c.errorOf(c.named(op, code), code, message, members)
		return resp, err
	}
	shape := c.model.Operations[op]
	if shape == nil || len(messages) != 1 {
		return nil, errors.New("an operation of the scope answers with one message")
	}
	data, err := json.Marshal(messages[0])
	if err != nil {
		return nil, errors.New("the answer is no JSON")
	}
	body, wrong := c.written(shape.Output, data)
	if wrong != nil {
		return nil, errors.New(wrong.at + ": " + wrong.rule)
	}
	resp.Body = body
	return resp, nil
}

// errorOf writes an error with the members that the model has for it; id is empty for one that every service has. A member that
// has to be there and that nobody gave is made up.
func (c *Codec) errorOf(id, code, message string, members object) ([]byte, error) {
	if id == "" {
		if len(members) > 0 {
			return nil, fmt.Errorf("%s has a message and no other members", code)
		}
		return errorBody(code, "message", message), nil
	}
	fields := object{}
	for name, ref := range c.model.Shape(id).Members {
		switch value, given := members[name]; {
		case given:
			fields[name] = value
		case name == "message", name == "Message":
			fields[name] = message
		case isRequired(ref):
			var left []string
			if fields[name], _ = c.makeUp(ref, "/"+name, []string{id}, &left); len(left) > 0 {
				return nil, fmt.Errorf("%s has to have %s, and nothing is known that fits, so it has to be given", code, name)
			}
		}
	}
	for name := range members {
		if _, known := fields[name]; !known {
			return nil, fmt.Errorf("the model has no member %s in %s", name, code)
		}
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return nil, fmt.Errorf("the members of %s are no JSON", code)
	}
	whole, _ := codec.Decode(data) // it was just written
	plain, _ := whole.(object)
	if wrong := c.CheckObject(id, plain, nil); len(wrong) > 0 {
		return nil, fmt.Errorf("%s: %s %s", code, wrong[0].At, wrong[0].Rule)
	}
	body, wrong := c.written(awsmodel.Ref{Target: id}, data)
	if wrong != nil {
		return nil, fmt.Errorf("%s: %s %s", code, wrong.at, wrong.rule)
	}
	sent, _ := codec.Decode(body)
	out, _ := sent.(object)
	out[codeField] = code
	return json.Marshal(out)
}

func errorBody(code, name, message string) []byte {
	body, _ := json.Marshal(map[string]string{codeField: code, name: message})
	return body
}

// Refusal is an error of the harness itself, for a client of a service.
func (c *Codec) Refusal(status int, message string) (mediaType string, body []byte) {
	code, err := c.codeOf("", status)
	if err != nil {
		code = internalFailure
	}
	return c.mediaType, errorBody(code, "message", message)
}
