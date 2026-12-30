// Package oas has what reading an OpenAPI document needs in more than one place: walking its raw JSON,
// and loading it with the patterns left out that Go cannot compile.
package oas

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
)

// Methods are the keys of a path item that hold an operation.
func Methods() []string {
	return []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}
}

// named are the keys whose value has names of its own as keys. A property may be called "default", and
// "default" is a response.
var named = map[string]bool{
	"properties": true, "patternProperties": true, "$defs": true, "definitions": true, "dependentSchemas": true,
	"schemas": true, "responses": true, "headers": true, "content": true, "links": true, "callbacks": true,
	"encoding": true, "requestBodies": true, "securitySchemes": true, "pathItems": true, "paths": true,
}

// HoldsNames tells whether the keys below this one are names, and no keywords.
func HoldsNames(key string) bool { return named[key] }

// Walk calls visit for every object of a document, or of a part of one, with its JSON pointer. It leaves
// out what is data and not specification: examples, defaults, enums and extensions.
func Walk(node any, pointer string, visit func(pointer string, object map[string]any) error) error {
	switch node := node.(type) {
	case []any:
		for i, e := range node {
			if err := Walk(e, pointer+"/"+strconv.Itoa(i), visit); err != nil {
				return err
			}
		}
	case map[string]any:
		if err := visit(pointer, node); err != nil {
			return err
		}
		for _, key := range slices.Sorted(maps.Keys(node)) {
			at := pointer + "/" + Escape(key)
			names, isMap := node[key].(map[string]any)
			switch {
			case key == "example" || key == "default" || key == "enum" || key == "const" || strings.HasPrefix(key, "x-"):
				continue
			case key == "examples" || key == "parameters" && isMap || named[key] && isMap:
				for _, name := range slices.Sorted(maps.Keys(names)) {
					value := names[name]
					if key == "examples" { // the value is data, but the example may be a reference
						if value = reference(value); value == nil {
							continue
						}
					}
					if err := Walk(value, at+"/"+Escape(name), visit); err != nil {
						return err
					}
				}
			default:
				if err := Walk(node[key], at, visit); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func reference(v any) any {
	if m, ok := v.(map[string]any); ok && m["$ref"] != nil {
		return map[string]any{"$ref": m["$ref"]}
	}
	return nil
}

// Escape writes a key as a step of a JSON pointer.
func Escape(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

// Unescape reads a step of a JSON pointer.
func Unescape(step string) string {
	return strings.ReplaceAll(strings.ReplaceAll(step, "~1", "/"), "~0", "~")
}

// UncheckedPatterns lists the patterns of a document that Go cannot compile, by JSON pointer.
func UncheckedPatterns(doc any) []string {
	out := []string{}
	_ = Walk(doc, "", func(pointer string, object map[string]any) error {
		if pattern, ok := object["pattern"].(string); ok {
			if _, err := regexp.Compile(pattern); err != nil {
				out = append(out, pointer+"/pattern")
			}
		}
		return nil
	})
	return out
}

// Load reads an OpenAPI document and validates it, without the patterns that nothing can check. It opens
// no other file and makes no call.
func Load(data []byte, uncheckedPatterns []string) (*openapi3.T, error) {
	if len(uncheckedPatterns) > 0 {
		var doc any
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			return nil, err
		}
		for _, pointer := range uncheckedPatterns {
			if err := remove(doc, pointer); err != nil {
				return nil, err
			}
		}
		var err error
		if data, err = json.Marshal(doc); err != nil {
			return nil, err
		}
	}
	doc, err := openapi3.NewLoader().LoadFromData(data)
	if err != nil {
		return nil, err
	}
	// The vendors' own examples and defaults do not always fit their schemas.
	if err := doc.Validate(context.Background(), openapi3.DisableExamplesValidation(), openapi3.DisableSchemaDefaultsValidation()); err != nil {
		return nil, err
	}
	return doc, nil
}

func remove(doc any, pointer string) error {
	steps := strings.Split(pointer, "/")[1:]
	for i, step := range steps {
		switch node := doc.(type) {
		case map[string]any:
			key := Unescape(step)
			if _, ok := node[key]; !ok {
				return fmt.Errorf("%s: is not in the document", pointer)
			}
			if i == len(steps)-1 {
				if _, isText := node[key].(string); key != "pattern" || !isText { // a property can have the name
					return fmt.Errorf("%s: is not a pattern", pointer)
				}
				delete(node, key)
				return nil
			}
			doc = node[key]
		case []any:
			n, err := strconv.Atoi(step)
			if err != nil || n < 0 || n >= len(node) || i == len(steps)-1 {
				return fmt.Errorf("%s: is not in the document", pointer)
			}
			doc = node[n]
		default:
			return fmt.Errorf("%s: is not in the document", pointer)
		}
	}
	return fmt.Errorf("%q: is not the pointer of a pattern", pointer)
}
