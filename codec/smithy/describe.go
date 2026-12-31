package smithy

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/awsmodel"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

const (
	core    = awsmodel.Core
	schemas = "#/components/schemas/"
)

type object = map[string]any

// describe says in OpenAPI what the model says of the plain form, as a folder for package openapi.
func (c *Codec) describe(folder *contract.Folder, id string) (*contract.Folder, error) {
	components, paths := object{}, object{}
	for name, s := range c.model.Shapes {
		if s.Type != "service" && s.Type != "operation" {
			components[componentName(name)] = c.schemaOf(s, s.Traits)
		}
	}
	config := *folder.Config
	config.Corrections, config.Answers, config.UndeclaredParams, config.OptionalSlashes = nil, nil, nil, nil
	config.ErrorEnvelopes = map[string]contract.SpecEnvelope{id: {None: true}}
	config.Pages = maps.Clone(config.Pages)
	if config.Pages == nil {
		config.Pages = map[string]contract.PageParams{}
	}
	for name := range c.operations {
		op := c.model.Operations[name]
		responses := object{"200": object{"description": "", "content": object{"application/json": object{"schema": c.ref(op.Output)}}}}
		for _, error := range c.errorsOf(name) {
			responses[strconv.Itoa(awsmodel.StatusOf(c.model.Shape(error).Traits))] = object{"description": ""}
		}
		parameters := []any{}
		for _, member := range c.plainMembers(name) {
			ref := c.model.Shape(op.Input.Target).Members[member]
			parameters = append(parameters, object{"name": member, "in": "query", "required": isRequired(ref), "schema": c.ref(ref)})
		}
		paths["/"+name] = object{"post": object{"operationId": name, "parameters": parameters, "responses": responses,
			"requestBody": object{"content": object{"application/json": object{"schema": c.ref(op.Input)}}}}}
		config.Pages[name] = c.pagesOf(name, config.Pages[name])
	}
	data, err := json.Marshal(object{"openapi": "3.0.3", "info": object{"title": id, "version": "1"}, "paths": paths, "components": object{"schemas": components}})
	if err != nil {
		return nil, err
	}
	index := &contract.Index{Format: contract.FormatOpenAPI}
	for _, op := range c.index.Operations {
		index.Operations = append(index.Operations, contract.IndexOperation{ID: op.ID, Method: http.MethodPost, Path: "/" + op.ID})
	}
	spec := *folder.Specs[id]
	spec.Format, spec.SubsetData, spec.Index, spec.UncheckedPatterns = contract.FormatOpenAPI, data, index, nil
	return &contract.Folder{Scope: folder.Scope, SignIn: contract.SignIn{None: true}, Config: &config, Specs: map[string]*contract.Spec{id: &spec}}, nil
}

// componentName is the name of a shape in the description, where a # cannot be in one.
func componentName(id string) string { return strings.ReplaceAll(id, "#", ".") }

func component(id string) string { return schemas + oas.Escape(componentName(id)) }

func isRequired(ref awsmodel.Ref) bool { return ref.Traits[core+"required"] != nil }

// constraints are the traits that say which values a shape takes. A member can have them in the place of its shape.
var constraints = []string{core + "length", core + "pattern", core + "range", core + "uniqueItems"}

// ref is the schema of what a member holds.
func (c *Codec) ref(ref awsmodel.Ref) object {
	own := slices.ContainsFunc(constraints, func(trait string) bool { return ref.Traits[trait] != nil })
	s := c.model.Shape(ref.Target)
	if c.model.Shapes[ref.Target] != nil && !own {
		return object{"$ref": component(ref.Target)}
	}
	traits := maps.Clone(s.Traits)
	if traits == nil {
		traits = object{}
	}
	maps.Copy(traits, ref.Traits)
	return c.schemaOf(s, traits)
}

func (c *Codec) schemaOf(s *awsmodel.Shape, traits object) object {
	out := object{}
	limit := func(trait, least, most string) {
		of, _ := traits[core+trait].(object)
		for name, key := range map[string]string{"min": least, "max": most} {
			if of[name] != nil {
				out[key] = of[name]
			}
		}
	}
	switch s.Type {
	case "string", "enum":
		out["type"] = "string"
		limit("length", "minLength", "maxLength")
		if text, ok := traits[core+"pattern"].(string); ok {
			if pattern, ok := awsmodel.Pattern(text); ok {
				out["pattern"] = pattern
			}
		}
		var values []any
		for name, member := range s.Members {
			value, there := member.Traits[core+"enumValue"]
			if !there {
				value = name
			}
			values = append(values, value)
		}
		older, _ := traits[core+"enum"].([]any)
		for _, one := range older {
			value, _ := one.(object)
			values = append(values, value["value"])
		}
		if values != nil {
			slices.SortFunc(values, func(a, b any) int { return strings.Compare(text(a), text(b)) })
			out["enum"] = values
		}
	case "timestamp":
		out["type"], out["format"] = "string", "date-time"
	case "blob":
		out["type"], out["format"] = "string", "byte"
	case "boolean":
		out["type"] = "boolean"
	case "byte", "short", "integer", "long", "bigInteger", "intEnum":
		out["type"] = "integer"
		limit("range", "minimum", "maximum")
		if s.Type == "intEnum" {
			values := []any{}
			for _, member := range s.Members {
				values = append(values, member.Traits[core+"enumValue"])
			}
			slices.SortFunc(values, func(a, b any) int { return strings.Compare(text(a), text(b)) })
			out["enum"] = values
		}
	case "float", "double", "bigDecimal":
		out["type"] = "number"
		limit("range", "minimum", "maximum")
	case "list", "set":
		out["type"], out["items"] = "array", c.ref(s.Member)
		limit("length", "minItems", "maxItems")
		if traits[core+"uniqueItems"] != nil || s.Type == "set" {
			out["uniqueItems"] = true
		}
	case "map":
		out["type"], out["additionalProperties"] = "object", c.ref(s.Value)
		limit("length", "minProperties", "maxProperties")
	case "structure", "union":
		fields, required := object{}, []string{}
		for name, member := range s.Members {
			fields[name] = c.ref(member)
			if isRequired(member) {
				required = append(required, name)
			}
		}
		out["type"], out["properties"] = "object", fields
		if len(fields) == 0 {
			out["additionalProperties"] = false
		}
		if slices.Sort(required); len(required) > 0 {
			out["required"] = required
		}
		if s.Type == "union" { // which has one of its members
			out["minProperties"], out["maxProperties"] = 1, 1
		}
	}
	return out // of a document, which can be anything, it says nothing
}

func text(v any) string {
	if texts := codec.Texts(v); len(texts) == 1 {
		return texts[0]
	}
	return ""
}

// isPlain tells whether a type of the model is a text, a number or a boolean in the plain form.
func isPlain(kind string) bool {
	return !slices.Contains([]string{"structure", "union", "list", "set", "map", "document", ""}, kind)
}

// plainMembers are the members of a request that have a plain value.
func (c *Codec) plainMembers(op string) (out []string) {
	for name, ref := range c.model.Shape(c.model.Operations[op].Input.Target).Members {
		if isPlain(c.model.Shape(ref.Target).Type) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// split writes a request in the plain form as the description has it.
func (c *Codec) split(op string, fields object) (query string, body []byte) {
	values, rest := url.Values{}, maps.Clone(fields)
	for _, name := range c.plainMembers(op) {
		if texts := codec.Texts(fields[name]); len(texts) == 1 {
			values.Set(name, texts[0])
			delete(rest, name)
		}
	}
	if len(rest) > 0 {
		body, _ = json.Marshal(rest) // it came from JSON
	}
	return values.Encode(), body
}

// pagesOf reads from the model how the pages of a list go on. What harness.yaml says goes before it.
func (c *Codec) pagesOf(op string, own contract.PageParams) contract.PageParams {
	paged, _ := c.model.Operations[op].Traits[core+"paginated"].(object)
	if own.Page+own.Offset+own.Cursor+own.LastID == "" {
		own.Cursor, _ = paged["inputToken"].(string)
	}
	if own.Size == "" {
		own.Size, _ = paged["pageSize"].(string)
	}
	if next, _ := paged["outputToken"].(string); own.Next == "" && next != "" {
		own.Next = "/" + strings.ReplaceAll(next, ".", "/")
	}
	return own
}
