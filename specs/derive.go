package specs

import (
	"bytes"
	"fmt"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
	"github.com/compliance-framework/ccf-plugin-harness/internal/shape"
)

// Derived is what is kept of a specification. The same source and the same scope give the same bytes.
type Derived struct {
	Format            string
	Subset            []byte
	Index             []byte
	Transforms        []string
	UncheckedPatterns []string
	Licence           []byte // its text; nil for a specification that is not vendored
}

// document reads a specification, and tells its format from what is in it.
func document(data []byte) (*openAPI, error) {
	name := "specification.yaml"
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		name = "specification.json"
	}
	v, problems := shape.Parse(name, data)
	if len(problems) > 0 {
		return nil, fmt.Errorf("the specification cannot be read: %s", problems[0])
	}
	doc, _ := v.(map[string]any)
	if _, ok := doc["openapi"].(string); !ok {
		return nil, fmt.Errorf("the specification is not OpenAPI 3, the only format that harness reads yet")
	}
	return parseOpenAPI(doc)
}

// Derive takes the operations of a scope out of a specification. envelope is the schema of the vendor's
// errors, as harness.yaml names it; empty when it says that there is none.
func Derive(data []byte, scope []contract.ScopeOperation, envelope string) (*Derived, error) {
	doc, err := document(data)
	if err != nil {
		return nil, err
	}
	subset, err := doc.subset(scope, envelope)
	if err != nil {
		return nil, err
	}
	out := &Derived{Format: contract.FormatOpenAPI, Transforms: []string{}, UncheckedPatterns: oas.UncheckedPatterns(subset)}
	if out.Subset, err = contract.JSON(subset); err != nil {
		return nil, err
	}
	if out.Index, err = doc.index(); err != nil {
		return nil, err
	}
	if _, err := oas.Load(out.Subset, out.UncheckedPatterns); err != nil {
		return nil, fmt.Errorf("the subset is not a valid OpenAPI document: %w", err)
	}
	return out, nil
}
