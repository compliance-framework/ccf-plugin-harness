// Package shape reads the files of the contract. A file format is a Go type: its fields and their tags
// are what a file is checked against, and what the format's JSON Schema is written from. So the
// loader, the type and the schema cannot differ.
package shape

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"path"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Problem is one thing wrong in a file. It says where, and never what the value is: some of these
// files hold credentials.
type Problem struct {
	At      string // such as operations[3].id; empty for the whole file
	Message string
}

func (p Problem) String() string {
	if p.At == "" {
		return p.Message
	}
	return p.At + ": " + p.Message
}

// What one YAML document may expand to, so that aliases cannot fill the memory: neither many values, nor
// one long text many times.
const (
	maxValues = 2_000_000
	maxBytes  = 100 << 20
	maxDepth  = 200
)

// Parse reads one document into map[string]any, []any, string, bool, json.Number and nil. A file whose
// name ends in .json is read as JSON, any other as YAML. A key that is there twice is a problem, and so
// is a second document.
func Parse(name string, data []byte) (any, []Problem) {
	var p parser
	var v any
	if path.Ext(name) == ".json" {
		v = p.json(data)
	} else {
		v = p.yaml(data)
	}
	if len(p.problems) > 0 {
		return nil, p.problems
	}
	return v, nil
}

type parser struct {
	values   int
	bytes    int
	expanded map[*yaml.Node]bool // the anchors that are being expanded
	problems []Problem
}

func (p *parser) fail(at, format string, args ...any) any {
	p.problems = append(p.problems, Problem{at, fmt.Sprintf(format, args...)})
	return nil
}

func (p *parser) json(data []byte) any {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := p.jsonValue(dec, "", 0)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return p.fail("", "the file is empty or ends too early")
		}
		return p.fail("", "not JSON, at byte %d", dec.InputOffset()) // the error's own text quotes the file
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return p.fail("", "there is something after the JSON value")
	}
	return v
}

func (p *parser) jsonValue(dec *json.Decoder, at string, depth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok {
	case json.Delim('{'):
		out := map[string]any{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return nil, err
			}
			k, _ := key.(string) // the decoder accepts nothing else here
			if _, twice := out[k]; twice {
				p.fail(join(at, k), "the key is there twice")
			}
			if out[k], err = p.jsonValue(dec, join(at, k), depth+1); err != nil {
				return nil, err
			}
		}
		_, err := dec.Token()
		return out, err
	case json.Delim('['):
		out := []any{}
		for dec.More() {
			v, err := p.jsonValue(dec, index(at, len(out)), depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		_, err := dec.Token()
		return out, err
	}
	if n, ok := tok.(json.Number); ok {
		return number(n.String()), nil
	}
	return tok, nil
}

func (p *parser) yaml(data []byte) any {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc, next yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return p.fail("", "the file is empty")
		}
		if line := yamlLine.FindString(err.Error()); line != "" { // the rest of the error can quote the file
			return p.fail("", "%s: not YAML", line)
		}
		return p.fail("", "not YAML")
	}
	if err := dec.Decode(&next); !errors.Is(err, io.EOF) {
		return p.fail("", "there is something after the first document")
	}
	p.expanded = map[*yaml.Node]bool{}
	return p.node(doc.Content[0], "", 0)
}

var yamlLine = regexp.MustCompile(`line \d+`)

func (p *parser) node(n *yaml.Node, at string, depth int) any {
	p.bytes += len(n.Value)
	if p.values++; p.values > maxValues || p.bytes > maxBytes || depth > maxDepth {
		if p.values <= maxValues+1 { // once is enough
			p.fail("", "the document is too large or too deep")
		}
		p.values = maxValues + 1
		return nil
	}
	switch n.Kind {
	case yaml.AliasNode:
		if p.expanded[n.Alias] {
			return p.fail(at, "line %d: the alias holds itself", n.Line)
		}
		p.expanded[n.Alias] = true
		defer delete(p.expanded, n.Alias)
		return p.node(n.Alias, at, depth+1)
	case yaml.SequenceNode:
		out := make([]any, len(n.Content))
		for i, e := range n.Content {
			out[i] = p.node(e, index(at, i), depth+1)
		}
		return out
	case yaml.MappingNode:
		out := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			p.bytes += len(k.Value)
			if tag := k.ShortTag(); k.Kind != yaml.ScalarNode || tag != "!!str" && tag != "!!int" {
				p.fail(at, "line %d: a key must be a word or a whole number", k.Line)
				continue
			}
			if _, twice := out[k.Value]; twice {
				p.fail(join(at, k.Value), "line %d: the key is there twice", k.Line)
			}
			out[k.Value] = p.node(v, join(at, k.Value), depth+1)
		}
		return out
	}
	return p.scalar(n, at)
}

// plain is a number as JSON writes it, too.
var plain = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)

// number gives a number with every digit that it has, for a float64 does not hold each. A whole one gets the
// form without a point and an exponent: clients that read an id take no other. An exact fraction costs what its
// exponent says, so a number with a large one stays as it is written: a small file could hold a run up else.
func number(text string) json.Number {
	mantissa, exponent, _ := strings.Cut(strings.ToLower(text), "e")
	switch {
	case len(text) >= 100 || mantissa == text && !strings.Contains(text, "."):
		return json.Number(text)
	case strings.Trim(mantissa, "-0.") == "":
		return "0"
	case len(strings.TrimLeft(exponent, "+-0")) > 2:
		return json.Number(text)
	}
	if r, ok := new(big.Rat).SetString(text); ok && r.IsInt() && len(r.Num().String()) <= 41 {
		return json.Number(r.Num().String())
	}
	return json.Number(text)
}

func (p *parser) scalar(n *yaml.Node, at string) any {
	switch n.ShortTag() {
	case "!!null":
		return nil
	case "!!str", "!!timestamp": // a date that is not in quotes is the text it is written as
		return n.Value
	case "!!bool", "!!int", "!!float":
		var v any
		if err := n.Decode(&v); err != nil {
			return p.fail(at, "line %d: cannot be read", n.Line)
		}
		switch v := v.(type) {
		case bool:
			return v
		case float64:
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return p.fail(at, "line %d: must be a finite number", n.Line)
			}
			if plain.MatchString(n.Value) {
				return number(n.Value)
			}
			return json.Number(strconv.FormatFloat(v, 'g', -1, 64))
		default:
			return json.Number(fmt.Sprint(v))
		}
	}
	return p.fail(at, "line %d: the type of the value is not accepted", n.Line)
}

func join(at, key string) string {
	if at == "" {
		return key
	}
	return at + "." + key
}

func index(at string, i int) string { return at + "[" + strconv.Itoa(i) + "]" }
