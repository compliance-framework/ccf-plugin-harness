// Package docs writes the pages of docs/formats, a table of fields for each file format, from the JSON
// Schemas of the contract. Its tests check the other pages: their links, and the commands in them.
package docs

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

//go:generate go run ./cmd ../../docs/formats

const generated = "<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->\n\n"

// Formats gives the pages by file name, as they have to be in docs/formats.
func Formats() (map[string][]byte, error) {
	schemas := contract.Schemas()
	out := map[string][]byte{}
	index := "# File formats\n\n" + generated +
		"Every file that the harness reads or writes, with a table of its fields. A key that is not in the table is refused in a file that the harness reads.\n\n" +
		"| Page | File |\n|---|---|\n"
	for _, file := range slices.Sorted(maps.Keys(schemas)) {
		name := strings.TrimSuffix(file, ".schema.json")
		var doc yaml.Node // JSON is YAML too, and a node keeps the order of the keys
		if err := yaml.Unmarshal(schemas[file], &doc); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if len(doc.Content) == 0 {
			return nil, fmt.Errorf("%s is empty", file)
		}
		schema := doc.Content[0]
		title := text(schema, "title")
		if title == "" {
			return nil, fmt.Errorf("%s has no title", file)
		}
		index += fmt.Sprintf("| [%s](%s.md) | %s |\n", name, name, cell(title))
		out[name+".md"] = []byte(page(name, title, file, schema))
	}
	out["README.md"] = []byte(index)
	return out, nil
}

func page(name, title, file string, schema *yaml.Node) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n%s%s. The schema is [contract/schemas/%s](../../contract/schemas/%s).\n\n", name, generated, title, file, file)
	b.WriteString("`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.\n\n")
	b.WriteString("| Field | Value | Needed | Meaning |\n|---|---|---|---|\n")
	rows(&b, "", schema)
	for _, rule := range []string{"allOf", "anyOf", "oneOf", "not"} {
		if get(schema, rule) != nil {
			b.WriteString("\nThe schema also says which of these fields go together.\n")
			break
		}
	}
	return b.String()
}

// rows writes a line for each field of an object, and below it those of the objects in it.
func rows(b *strings.Builder, at string, s *yaml.Node) {
	if items := get(s, "items"); items != nil {
		rows(b, at+"[]", items)
		return
	}
	var needed []string
	if list := get(s, "required"); list != nil {
		for _, n := range list.Content {
			needed = append(needed, n.Value)
		}
	}
	if fields := get(s, "properties"); fields != nil {
		for i := 0; i+1 < len(fields.Content); i += 2 {
			key, field := fields.Content[i].Value, fields.Content[i+1]
			path := strings.TrimPrefix(at+"."+key, ".")
			yes := ""
			if slices.Contains(needed, key) {
				yes = "yes"
			}
			fmt.Fprintf(b, "| `%s` | %s | %s | %s |\n", path, value(field), yes, cell(text(field, "description")))
			rows(b, path, field)
		}
	}
	if more := get(s, "additionalProperties"); more != nil && more.Kind == yaml.MappingNode {
		rows(b, strings.TrimPrefix(at+".<name>", "."), more)
	}
}

// value says in words what a field holds.
func value(s *yaml.Node) string {
	if either := get(s, "anyOf"); either != nil && get(s, "type") == nil {
		words := make([]string, len(either.Content))
		for i, one := range either.Content {
			words[i] = value(one)
		}
		return strings.Join(words, ", or ")
	}
	if enum := get(s, "enum"); enum != nil {
		words := make([]string, len(enum.Content))
		for i, n := range enum.Content {
			words[i] = "`" + cell(n.Value) + "`"
		}
		return strings.Join(words, ", ")
	}
	kind := text(s, "type")
	switch kind {
	case "array":
		if items := get(s, "items"); items != nil {
			return "list: " + value(items)
		}
		return "list"
	case "object":
		if more := get(s, "additionalProperties"); more != nil && more.Kind == yaml.MappingNode && len(more.Content) > 0 {
			return "by name: " + value(more)
		}
		return "object"
	case "":
		if get(s, "type") != nil {
			return "text, number or boolean"
		}
		return "any"
	case "string":
		kind = "text"
		if format := text(s, "format"); format != "" {
			kind = format
		}
	}
	low, high := text(s, "minimum"), text(s, "maximum")
	switch {
	case low != "" && high != "":
		kind += ", " + low + " to " + high
	case cmp.Or(low, high) != "":
		kind += map[bool]string{true: ", at least ", false: ", at most "}[low != ""] + cmp.Or(low, high)
	}
	return kind
}

// cell is a text in a table of Markdown.
func cell(s string) string {
	return strings.NewReplacer("|", `\|`, "<", "&lt;", "\n", " ").Replace(s)
}

func get(s *yaml.Node, key string) *yaml.Node {
	if s.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(s.Content); i += 2 {
		if s.Content[i].Value == key {
			return s.Content[i+1]
		}
	}
	return nil
}

func text(s *yaml.Node, key string) string {
	if n := get(s, key); n != nil && n.Kind == yaml.ScalarNode {
		return n.Value
	}
	return ""
}
