package openapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// describe puts the answers that harness.yaml describes into a subset, whose specification has the status and says nothing
// of a body, or something wrong, and the corrections of single schemas. From there on they are judged like all others. An operation that the scope does not have
// is not in the subset.
func describe(subset []byte, config *contract.Config, scope *contract.Scope, id string) ([]byte, error) {
	var doc map[string]any
	read := func() error {
		if doc != nil {
			return nil
		}
		dec := json.NewDecoder(bytes.NewReader(subset))
		dec.UseNumber()
		return dec.Decode(&doc)
	}
	for i, one := range config.Corrections {
		if one.Spec != id {
			continue
		}
		if err := read(); err != nil {
			return nil, err
		}
		if why := correct(doc, one); why != "" {
			return nil, fmt.Errorf("%s: corrections[%d]: %s", contract.ConfigFile, i, why)
		}
	}
	for i, a := range config.Answers {
		if op, ok := scope.Operation(a.Op); !ok || op.Spec != id {
			continue
		}
		if err := read(); err != nil {
			return nil, err
		}
		if why := putAnswer(doc, a); why != "" {
			return nil, fmt.Errorf("%s: answers[%d]: %s", contract.ConfigFile, i, why)
		}
	}
	if doc == nil {
		return subset, nil
	}
	return json.Marshal(doc)
}

// correct puts a schema in the place of another one.
func correct(doc map[string]any, one contract.Correction) (why string) {
	steps := strings.Split(strings.TrimPrefix(one.At, "#/"), "/")
	last := len(steps) - 1
	var at any = doc
	for i, step := range steps {
		step = oas.Unescape(step)
		here := "#/" + strings.Join(steps[:i], "/")
		var next any
		var put func()
		switch holder := at.(type) {
		case map[string]any:
			if ref, isRef := holder["$ref"].(string); isRef {
				return fmt.Sprintf("%s: %s is a reference to %s: name the place in that one", one.At, here, ref)
			}
			next, put = holder[step], func() { holder[step] = one.Schema }
		case []any: // such as allOf
			if n, err := strconv.Atoi(step); err == nil && n >= 0 && n < len(holder) {
				next, put = holder[n], func() { holder[n] = one.Schema }
			}
		}
		if next == nil {
			return fmt.Sprintf("%s: the subset has no %s in %s. It has the schemas that the operations of the scope use", one.At, step, here)
		}
		if i < last {
			at = next
			continue
		}
		if _, isSchema := next.(map[string]any); !isSchema {
			return one.At + " is no schema"
		}
		put()
	}
	return ""
}

func putAnswer(doc map[string]any, a contract.DescribedAnswer) (why string) {
	op := operationOf(doc, a.Op)
	responses, _ := op["responses"].(map[string]any)
	code := strconv.Itoa(a.Status)
	var declared map[string]any
	for _, key := range []string{code, code[:1] + "XX", "default"} {
		if declared = resolved(doc, responses[key]); declared != nil {
			break
		}
	}
	if declared == nil {
		return fmt.Sprintf("the specification does not have the status %d for %s", a.Status, a.Op)
	}
	switch content, _ := declared["content"].(map[string]any); {
	case len(content) > 0 && a.Instead == "":
		return fmt.Sprintf("the specification says already what %s answers with the status %d: leave this out, or say under instead what is wrong there", a.Op, a.Status)
	case len(content) == 0 && a.Instead != "":
		return fmt.Sprintf("the specification has no body for %s with the status %d, so nothing is wrong there: leave instead out", a.Op, a.Status)
	}
	components, ok := doc["components"].(map[string]any)
	if !ok {
		components = map[string]any{}
		doc["components"] = components
	}
	schemas, ok := components["schemas"].(map[string]any)
	if !ok {
		schemas = map[string]any{}
		components["schemas"] = schemas
	}
	if schemas[a.Name] != nil {
		return "the specification has a schema " + a.Name + " already: take another name"
	}
	schemas[a.Name] = a.Schema
	own := map[string]any{"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/" + a.Name}}}}
	for key, v := range declared {
		if key != "content" {
			own[key] = v
		}
	}
	responses[code] = own
	return ""
}

// operationOf finds an operation by its id, or by its method and path when it has none.
func operationOf(doc map[string]any, id string) map[string]any {
	paths, _ := doc["paths"].(map[string]any)
	for path, item := range paths {
		item := resolved(doc, item)
		for _, method := range oas.Methods() {
			if op, ok := item[method].(map[string]any); ok && (op["operationId"] == id || op["operationId"] == nil && strings.ToUpper(method)+" "+path == id) {
				return op
			}
		}
	}
	return nil
}

// resolved follows the references of a value within the document. It gives nil for one that leads nowhere.
func resolved(doc map[string]any, v any) map[string]any {
	const most = 20 // a reference can lead back to itself
	for range most {
		m, _ := v.(map[string]any)
		ref, isRef := m["$ref"].(string)
		if !isRef {
			return m
		}
		v = doc
		for step := range strings.SplitSeq(strings.TrimPrefix(ref, "#/"), "/") {
			at, _ := v.(map[string]any)
			v = at[oas.Unescape(step)]
		}
	}
	return nil
}
