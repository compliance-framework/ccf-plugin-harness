package contract

import (
	"cmp"
	"net/http"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/internal/httprule"
)

// Index lists what a full specification has. The vendored subset holds the scoped operations only, so
// without the index "not in the scope" and "not in the specification" would look the same.
type Index struct {
	Format string `json:"format" enum:"openapi|graphql|protobuf|smithy" doc:"The format of the specification, which says which of the other fields there are"`

	Operations []IndexOperation `json:"operations,omitzero" doc:"openapi, protobuf and smithy: every operation, sorted by id"`

	Roots    map[string]string   `json:"roots,omitempty" doc:"graphql: the root types by operation, such as query: Query"`
	Fields   map[string]string   `json:"fields,omitempty" keys:"field" doc:"graphql: the type of every Type.field"`
	Kinds    map[string]string   `json:"kinds,omitempty" doc:"graphql: the kind of every type"`
	Possible map[string][]string `json:"possible,omitempty" doc:"graphql: the object types of every interface and union"`
}

// IndexOperation is one operation of an OpenAPI specification, or one method of a service in a .proto file or a Smithy model.
type IndexOperation struct {
	ID           string   `json:"id" rule:"text" doc:"The operationId, or the method and the path when it has none or shares it with another operation; for protobuf <package>.<Service>/<Method>; for smithy the name of the operation"`
	Method       string   `json:"method" enum:"GET|PUT|POST|DELETE|OPTIONS|HEAD|PATCH|TRACE" doc:"The HTTP method; for protobuf and smithy it is POST"`
	Path         string   `json:"path" rule:"text" doc:"The path's template. Every operation of a smithy index has /, because a header names the operation"`
	MultiSegment []string `json:"multiSegment,omitempty" list:"unique" doc:"The path parameters that can hold a /"`

	Stream string     `json:"stream,omitempty" enum:"server|client|bidi" doc:"protobuf: who sends more than one message; left out when nobody does"`
	REST   []RESTForm `json:"rest,omitempty" doc:"protobuf: the REST calls that google.api.http has for the method, the first one first"`
}

// The values of IndexOperation.Stream.
const (
	StreamServer = "server"
	StreamClient = "client"
	StreamBidi   = "bidi"
)

// RESTForm is a REST call that is the same as a call of a method.
type RESTForm struct {
	Method string `json:"method" enum:"GET|PUT|POST|DELETE|PATCH" doc:"The HTTP method of the call"`
	Path   string `json:"path" rule:"text" doc:"The path's template, such as /v1/{parent=projects/*}/assets"`
	Body   string `json:"body,omitempty" rule:"text" doc:"The field of the request that the body holds, or * for all that the path does not have"`
}

// ParseIndex reads a <id>.index.json.
func ParseIndex(name string, data []byte) (*Index, error) { return parse[Index](name, data) }

func (x *Index) check() []Problem {
	var p problems
	graphql := x.Roots != nil || x.Fields != nil || x.Kinds != nil || x.Possible != nil
	if (x.Format != FormatGraphQL) != (x.Operations != nil) || (x.Format == FormatGraphQL) != graphql {
		p.add("", "an openapi index has operations, and a graphql index has roots, fields, kinds and possible; a protobuf index has operations too, and so has a smithy index")
	}
	for i, op := range x.Operations {
		at := indexed("operations", i)
		if i > 0 && x.Operations[i-1].ID >= op.ID {
			p.add(at+".id", "the ids must be sorted, and each there once")
		}
		if !strings.HasPrefix(op.Path, "/") {
			p.add(at+".path", "must start with /")
		}
		for _, name := range op.MultiSegment {
			if !strings.Contains(op.Path, "{"+name+"}") {
				p.add(at+".multiSegment", "%s is not in the path", name)
			}
		}
		x.checkMethod(op, at, &p)
	}
	return p
}

// checkMethod looks at what only a method of a .proto file has.
func (x *Index) checkMethod(op IndexOperation, at string, p *problems) {
	if x.Format != FormatProtobuf {
		if op.Stream != "" || op.REST != nil {
			p.add(at, "only a protobuf index has stream and rest")
		}
		return
	}
	if service, method, ok := strings.Cut(op.ID, "/"); !ok || service == "" || method == "" || strings.Contains(method, "/") || op.Path != "/"+op.ID || op.Method != http.MethodPost || op.MultiSegment != nil {
		p.add(at, "a method has the id <package>.<Service>/<Method>, that id behind a / as its path, and the method POST")
	}
	for i, form := range op.REST {
		if _, err := httprule.Parse(form.Path); err != nil {
			p.add(indexed(at+".rest", i)+".path", "%v", err)
		}
	}
}

// Operation finds an operation by its id.
func (x *Index) Operation(id string) (IndexOperation, bool) {
	i, ok := slices.BinarySearchFunc(x.Operations, id, func(op IndexOperation, id string) int { return cmp.Compare(op.ID, id) })
	if !ok {
		return IndexOperation{}, false
	}
	return x.Operations[i], true
}

// Has tells whether the specification has what an operation of the scope names. what is the part that
// it does not have.
func (x *Index) Has(op ScopeOperation) (what string, ok bool) {
	if x.Format != FormatGraphQL {
		_, ok := x.Operation(op.ID)
		return op.ID, ok
	}
	kind, field, _ := strings.Cut(op.ID, ".")
	if root := x.Roots[strings.ToLower(kind)]; root == "" || x.Fields[root+"."+field] == "" {
		return op.ID, false
	}
	for _, f := range op.Fields {
		if x.Fields[f] == "" {
			return f, false
		}
	}
	return "", true
}
