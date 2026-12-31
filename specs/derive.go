package specs

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/shape"
)

// Derived is what is kept of a specification. The same source and the same scope give the same bytes.
type Derived struct {
	Format            string
	Subset            []byte
	Index             []byte
	Transforms        []string
	UncheckedPatterns []string
	ListsOfAnything   []string // JSON pointers in the subset of the lists that do not say of what
	Licence           []byte   // its text; nil for a specification that is not vendored
}

var openAPIKey = regexp.MustCompile(`(?m)^["']?(?:openapi|swagger)["']?[ \t]*:`)

// isOpenAPI tells the format of a specification from what is in it. A schema of GraphQL is no JSON, and has
// nowhere a line that begins with this key. What can only be a mistake counts as OpenAPI, whose reader names it.
func isOpenAPI(data []byte) bool {
	start := bytes.TrimSpace(data)
	return bytes.HasPrefix(start, []byte("{")) || bytes.HasPrefix(start, []byte("<")) || openAPIKey.Match(data)
}

// versioned is a specification that was read, whatever its format is, and can be compared with another version.
type versioned interface {
	format() string
	// version names it as given, or else as it does itself.
	version(name string) string
	// list gives all its operations by id.
	list() map[string]contract.SpecOperation
	// compare lists what a newer version, of the same format, has otherwise in an operation that both have.
	compare(newer versioned, op contract.ScopeOperation, spent *budget) ([]contract.SpecChange, error)
	// compareAll does so for all these operations and everything that they reach. Of an operation that it cannot decide it
	// says that, and why, and goes on with the others.
	compareAll(newer versioned, ids []string, spent *budget) (*wideDiff, error)
	// uncompared tells what a newer version has otherwise that is not compared: in these operations, or with all anywhere.
	uncompared(newer versioned, ids []string, all bool, spent *budget) ([]string, error)
}

// source is a specification that can be pinned too.
type source interface {
	versioned
	// derive takes the operations of a scope out of it.
	derive(scope []contract.ScopeOperation, envelope string) (*Derived, error)
	// offers tells whether it has what an operation of a scope or of a plan names, and what it lacks.
	offers(op contract.ScopeOperation) (what string, ok bool)
	// declares tells whether it lists a status for an operation that it has.
	declares(op string, status int) bool
	// madeFor checks that this, a subset, is what the scope needs as it is now.
	madeFor(scope []contract.ScopeOperation, spec *contract.Spec) error
}

func read(data []byte) (source, error) {
	if protospec.IsBundle(data) {
		return parseProtobuf(data)
	}
	if isOpenAPI(data) {
		return document(data)
	}
	return parseGraphQL(data)
}

// readVersion reads a specification of any format that can be compared.
func readVersion(data []byte) (versioned, error) {
	if protospec.IsBundle(data) || !isOpenAPI(data) {
		return read(data)
	}
	doc, err := tree(data)
	if err != nil {
		return nil, err
	}
	if doc[formatSmithy] != nil {
		return parseSmithy(doc)
	}
	return openAPIOf(doc)
}

// document reads an OpenAPI specification.
func document(data []byte) (*openAPI, error) {
	doc, err := tree(data)
	if err != nil {
		return nil, err
	}
	return openAPIOf(doc)
}

// tree reads a JSON or YAML document.
func tree(data []byte) (map[string]any, error) {
	if text := bytes.ToLower(bytes.TrimSpace(data[:min(len(data), 200)])); bytes.HasPrefix(text, []byte("<!doctype html")) || bytes.HasPrefix(text, []byte("<html")) {
		return nil, errors.New("this is a web page and no specification: use the address of the file itself, such as the one behind Raw or Download. For a vendor without one, write a specification of the operations that the plan needs, and name it there as a path")
	}
	name := "specification.yaml"
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		name = "specification.json"
	}
	v, problems := shape.Parse(name, data)
	if len(problems) > 0 {
		return nil, fmt.Errorf("the specification cannot be read: %s", problems[0])
	}
	doc, _ := v.(map[string]any)
	return doc, nil
}

func openAPIOf(doc map[string]any) (*openAPI, error) {
	if doc[formatSmithy] != nil {
		return nil, errors.New("the specification is a Smithy model: harness spec diff compares two versions of one, and nothing else reads it yet")
	}
	if version, ok := doc["swagger"]; ok {
		return nil, fmt.Errorf("the specification is Swagger %v, and harness reads OpenAPI 3: convert it with one of the converters there are, keep the result in the repo of the plan, and name that file in the plan", version)
	}
	if _, ok := doc["openapi"].(string); !ok {
		return nil, fmt.Errorf("the specification is not OpenAPI 3, the only format that harness reads yet")
	}
	return parseOpenAPI(doc)
}

// Derive takes the operations of a scope out of a specification. envelope is the schema of the vendor's
// errors, as harness.yaml names it; empty when it says that there is none. A GraphQL schema has none.
func Derive(data []byte, scope []contract.ScopeOperation, envelope string) (*Derived, error) {
	doc, err := read(data)
	if err != nil {
		return nil, err
	}
	return doc.derive(scope, envelope)
}

func (d *openAPI) derive(scope []contract.ScopeOperation, envelope string) (*Derived, error) {
	subset, err := d.subset(scope, envelope)
	if err != nil {
		return nil, err
	}
	out := &Derived{Format: contract.FormatOpenAPI, Transforms: []string{}, UncheckedPatterns: oas.UncheckedPatterns(subset), ListsOfAnything: oas.ListsOfAnything(subset)}
	if out.Subset, err = contract.JSON(subset); err != nil {
		return nil, err
	}
	if out.Index, err = d.index(); err != nil {
		return nil, err
	}
	if _, err := oas.Load(out.Subset, out.UncheckedPatterns); err != nil {
		return nil, fmt.Errorf("the subset is not a valid OpenAPI document: %w", err)
	}
	return out, nil
}
