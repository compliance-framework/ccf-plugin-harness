package openapi

import (
	"net/http"
	"slices"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const clientCredentials = "client_credentials"

// GrantError is a plan that names an operation for client credentials that gives its tokens for something else.
type GrantError struct{ Op, Why string }

func (e *GrantError) Error() string {
	return e.Op + " gives no token for client credentials: " + e.Why
}

// Unwrap makes it one of the things that have to agree.
func (e *GrantError) Unwrap() error { return &contract.MismatchError{Problems: []string{e.Error()}} }

// noGrant tells why the operation that a plan names cannot give a token for client credentials.
func (c *Codec) noGrant(op *operation) string {
	if why := otherGrant(op.route.Operation); why != "" {
		return why + ". The harness has no other flow of OAuth 2.0"
	}
	status := http.StatusOK
	if !c.Declares(op.ID, status) && c.Declares(op.ID, http.StatusCreated) {
		status = http.StatusCreated
	}
	declared := response(op, status)
	if declared != nil && jsonOf(declared.Content) == nil || !c.DeclaresField(op.ID, status, "/access_token") {
		return "its answer has no access_token, which RFC 6749 wants in 5.1 and every client library reads. When the vendor answers so and only its specification does not say it, leave exchange out of the plan's auth, and name the address as oauth2.tokenUrl in " + contract.ConfigFile
	}
	return ""
}

// otherGrant tells why an operation cannot give a token for client credentials, when its body is declared for another
// grant only. It is empty when it can, or when the specification does not say.
func otherGrant(op *openapi3.Operation) string {
	if op.RequestBody == nil || op.RequestBody.Value == nil {
		return ""
	}
	why := ""
	for _, mediaType := range []string{"application/x-www-form-urlencoded", "application/json"} {
		media := op.RequestBody.Value.Content[mediaType]
		if media == nil {
			continue
		}
		if media.Schema == nil {
			return ""
		}
		reason := grantOf(media.Schema.Value, 0)
		if reason == "" {
			return ""
		}
		why = reason
	}
	return why
}

func grantOf(schema *openapi3.Schema, depth int) string {
	if schema == nil || depth > 20 {
		return ""
	}
	if grant := schema.Properties["grant_type"]; grant != nil && grant.Value != nil && len(grant.Value.Enum) > 0 && !slices.Contains(grant.Value.Enum, any(clientCredentials)) {
		var names []string
		for _, value := range grant.Value.Enum {
			if text, ok := value.(string); ok {
				names = append(names, text)
			}
		}
		return "its grant_type is " + strings.Join(names, " or ")
	}
	for _, name := range []string{"code", "refresh_token", "client_assertion", "assertion", "username", "password"} {
		if slices.Contains(schema.Required, name) {
			return "it requires " + name
		}
	}
	for _, part := range schema.AllOf {
		if why := grantOf(part.Value, depth+1); why != "" {
			return why
		}
	}
	for _, parts := range []openapi3.SchemaRefs{schema.OneOf, schema.AnyOf} {
		why := ""
		for _, part := range parts {
			if why = grantOf(part.Value, depth+1); why == "" {
				break
			}
		}
		if why != "" {
			return why
		}
	}
	return ""
}
