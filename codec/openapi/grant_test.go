package openapi

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

func TestOtherGrant(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	for body, want := range map[string]string{
		`{"FORM": {"schema": {"properties": {"grant_type": {"enum": ["client_credentials"]}}}}}`:                                       "",
		`{"FORM": {"schema": {"properties": {"grant_type": {"enum": ["refresh_token", "client_credentials"]}, "refresh_token": {}}}}}`: "",
		`{"FORM": {"schema": {"properties": {"grant_type": {"type": "string"}}}}}`:                                                     "",
		`{"FORM": {}}`:       "",
		`{"text/plain": {}}`: "",
		`{"FORM": {"schema": {"properties": {"grant_type": {"enum": ["authorization_code", "refresh_token"]}}}}}`:       "its grant_type is authorization_code or refresh_token",
		`{"application/json": {"schema": {"allOf": [{}, {"required": ["client_assertion"]}]}}}`:                         "it requires client_assertion",
		`{"FORM": {"schema": {"oneOf": [{"required": ["code"]}, {"required": ["refresh_token"]}]}}}`:                    "it requires refresh_token",
		`{"FORM": {"schema": {"oneOf": [{"required": ["code"]}, {"required": ["client_id"]}]}}}`:                        "",
		`{"FORM": {"schema": {"required": ["code"]}}, "application/json": {"schema": {"required": ["client_id"]}}}`:     "",
		`{"FORM": {"schema": {"required": ["client_id"]}}, "application/json": {"schema": {"required": ["password"]}}}`: "",
		`{"FORM": {"schema": {"anyOf": [{"properties": {"grant_type": {"enum": ["password"]}}}]}}}`:                     "its grant_type is password",
	} {
		op := &openapi3.Operation{}
		if err := json.Unmarshal([]byte(`{"requestBody": {"content": `+strings.ReplaceAll(body, "FORM", form)+`}}`), op); err != nil {
			t.Fatal(err)
		}
		if got := otherGrant(op); got != want {
			t.Errorf("%s: got %q, want %q", body, got, want)
		}
	}
	if got := otherGrant(&openapi3.Operation{}); got != "" {
		t.Errorf("without a body: %q", got)
	}
	own := &openapi3.Schema{}
	own.AllOf = openapi3.SchemaRefs{{Value: own}}
	op := &openapi3.Operation{RequestBody: &openapi3.RequestBodyRef{Value: &openapi3.RequestBody{Content: openapi3.Content{form: {Schema: &openapi3.SchemaRef{Value: own}}}}}}
	if got := otherGrant(op); got != "" {
		t.Errorf("a schema that leads to itself: %q", got)
	}
}
