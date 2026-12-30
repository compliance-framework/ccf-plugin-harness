// Package contract has the file formats of the harness: a Go type and a strict loader for each, and
// the JSON Schemas that are written from the types.
//
// A loader refuses a key it does not know, a value that breaks its rule, and a file that contradicts
// itself. What only another file can tell, such as whether an operation exists in the specification,
// is for the packages that read both.
package contract

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/compliance-framework/ccf-plugin-harness/internal/shape"
)

//go:generate go run ./internal/schemas

// Version is the contract's number, in /_emu/info and in the apiVersion of every file. A proxy refuses
// an emulator with another one.
const Version = 1

// Problem is one thing wrong in a file.
type Problem = shape.Problem

// InvalidError is a file that does not have its format.
type InvalidError struct {
	File     string
	Problems []Problem
}

func (e *InvalidError) Error() string {
	lines := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		lines[i] = e.File + ": " + p.String()
	}
	return strings.Join(lines, "\n")
}

// checker is a format with rules that its fields' tags cannot express.
type checker interface{ check() []Problem }

// parse reads one file. name is for the problems, and its extension tells JSON from YAML.
func parse[T any](name string, data []byte) (*T, error) {
	v, problems := shape.Parse(name, data)
	if len(problems) == 0 {
		var out T
		if out, problems = shape.Decode[T](v); len(problems) == 0 {
			if c, ok := any(&out).(checker); ok {
				problems = c.check()
			}
			if len(problems) == 0 {
				return &out, nil
			}
		}
	}
	return nil, &InvalidError{File: name, Problems: problems}
}

// problems collects what a check method finds.
type problems []Problem

func (p *problems) add(at, format string, args ...any) {
	*p = append(*p, Problem{At: at, Message: fmt.Sprintf(format, args...)})
}

// JSON writes a value of the contract as a file: indented, and with <, > and & as they are.
func JSON(v any) ([]byte, error) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

// YAML writes a value of the contract as a YAML file, with the keys in the order of the type.
func YAML(v any) ([]byte, error) {
	data, err := JSON(v)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil { // JSON is YAML, and a node keeps the order
		return nil, err
	}
	block(&doc)
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := errors.Join(enc.Encode(&doc), enc.Close()); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// block takes the JSON style off a node. The encoder still quotes what would read as another type.
func block(n *yaml.Node) {
	n.Style = 0
	for _, c := range n.Content {
		block(c)
	}
}

func indexed(list string, i int) string { return list + "[" + strconv.Itoa(i) + "]" }
