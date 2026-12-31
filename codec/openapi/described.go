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
// of a body, or something wrong. From there on they are judged like all others. An operation that the scope does not have
// is not in the subset.
func describe(subset []byte, answers []contract.DescribedAnswer, scope *contract.Scope, id string) ([]byte, error) {
	var doc map[string]any
	for i, a := range answers {
		if op, ok := scope.Operation(a.Op); !ok || op.Spec != id {
			continue
		}
		if doc == nil {
			dec := json.NewDecoder(bytes.NewReader(subset))
			dec.UseNumber()
			if err := dec.Decode(&doc); err != nil {
				return nil, err
			}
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
