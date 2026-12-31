// Package awsmodel reads the model of an AWS service as harness spec pin leaves it in a contract folder: one service with the
// operations of the scope, with mixins and apply statements worked in. Package specs reads the models that AWS publishes.
package awsmodel

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// Core is the namespace of Smithy itself.
const Core = "smithy.api#"

// Model is one service.
type Model struct {
	Shapes     map[string]*Shape
	Name       string            // of the service, without its namespace
	Protocol   string            // the first of Protocols that it speaks
	Signing    string            // what a signature calls the service
	Operations map[string]*Shape // by name
	Errors     []Ref             // of every operation
}

// Shape is a shape of a model. Of its keys each type has some.
type Shape struct {
	Type               string
	Members            map[string]Ref
	Member, Key, Value Ref
	Input, Output      Ref
	Operations, Errors []Ref
	Traits             map[string]any
}

// Ref leads to a shape, and can say more of it than the shape itself does.
type Ref struct {
	Target string
	Traits map[string]any
}

// Protocols are the forms in which AWS's clients speak to a service, the one that they take first when a service has several.
func Protocols() []string {
	return []string{"smithy.protocols#rpcv2Cbor", "aws.protocols#awsJson1_0", "aws.protocols#awsJson1_1", "aws.protocols#restJson1", "aws.protocols#restXml", "aws.protocols#awsQuery", "aws.protocols#ec2Query"}
}

// prelude has the types of the shapes that are in every model without a word.
var prelude = map[string]string{
	"String": "string", "Blob": "blob", "Timestamp": "timestamp", "Document": "document", "BigInteger": "bigInteger", "BigDecimal": "bigDecimal",
	"Boolean": "boolean", "Byte": "byte", "Short": "short", "Integer": "integer", "Long": "long", "Float": "float", "Double": "double",
	"PrimitiveBoolean": "boolean", "PrimitiveByte": "byte", "PrimitiveShort": "short", "PrimitiveInteger": "integer", "PrimitiveLong": "long",
	"PrimitiveFloat": "float", "PrimitiveDouble": "double", "Unit": "structure",
}

// Read reads a subset.
func Read(data []byte) (*Model, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	m := &Model{Operations: map[string]*Shape{}}
	if err := dec.Decode(m); err != nil {
		return nil, errors.New("is no Smithy model as JSON")
	}
	var service *Shape
	for _, id := range slices.Sorted(maps.Keys(m.Shapes)) {
		if s := m.Shapes[id]; s != nil && s.Type == "service" {
			service, m.Name = s, Local(id)
		}
	}
	if service == nil {
		return nil, errors.New("the model has no service")
	}
	for _, one := range Protocols() {
		if service.Traits[one] != nil && m.Protocol == "" {
			m.Protocol = Local(one)
		}
	}
	sigv4, _ := service.Traits["aws.auth#sigv4"].(map[string]any)
	m.Signing, _ = sigv4["name"].(string)
	m.Errors = service.Errors
	for _, ref := range service.Operations {
		op := m.Shapes[ref.Target]
		if op == nil {
			return nil, fmt.Errorf("the model does not have %s", ref.Target)
		}
		m.Operations[Local(ref.Target)] = op
	}
	return m, nil
}

// Shape gives a shape of the model or of the language.
func (m *Model) Shape(id string) *Shape {
	if s := m.Shapes[id]; s != nil {
		return s
	}
	return &Shape{Type: prelude[strings.TrimPrefix(id, Core)]}
}

// Local is the name of a shape without its namespace.
func Local(id string) string {
	_, name, _ := strings.Cut(id, "#")
	return name
}

// StatusOf is the status of an error. One without a status has 400, or 500 when it is the server's fault.
func StatusOf(traits map[string]any) int {
	if code, ok := traits[Core+"httpError"].(json.Number); ok {
		if n, err := code.Int64(); err == nil {
			return int(n)
		}
	}
	if traits[Core+"error"] == "server" {
		return http.StatusInternalServerError
	}
	return http.StatusBadRequest
}

var escape = regexp.MustCompile(`\\u([0-9A-Fa-f]{4})`)

// Pattern writes a pattern of a model as Go reads it. ok is false for one that Go cannot compile.
func Pattern(text string) (pattern string, ok bool) {
	pattern = escape.ReplaceAllString(text, `\x{$1}`)
	_, err := regexp.Compile(pattern)
	return pattern, err == nil
}

// UncheckedPatterns lists the patterns of a model that Go cannot compile, by JSON pointer.
func UncheckedPatterns(doc map[string]any) []string {
	out := []string{}
	var walk func(at string, v any)
	walk = func(at string, v any) {
		fields, _ := v.(map[string]any)
		for _, name := range slices.Sorted(maps.Keys(fields)) {
			place := at + "/" + strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
			if text, isText := fields[name].(string); isText && name == Core+"pattern" {
				if _, ok := Pattern(text); !ok {
					out = append(out, place)
				}
				continue
			}
			walk(place, fields[name])
		}
	}
	walk("", doc)
	return out
}
