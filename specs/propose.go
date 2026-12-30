package specs

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"unicode"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// ErrorProposal is a guess at the form of a vendor's errors. Schema is empty when the specification gives them no
// form, or one that nothing could be made for, and then Note tells it.
type ErrorProposal struct {
	Schema   string
	Template any
	Note     string // what a person has to check
}

// Proposal is what a specification tells of harness.yaml, for the operations of a scope.
type Proposal struct {
	Errors ErrorProposal
	Keys   []string // the headers in which the operations want an API key
	// KeyElsewhere is where the specification has the key when that is no header.
	KeyElsewhere string
	// Ways are those to sign in, by operation. One that says nothing the harness knows has none.
	Ways map[string][]contract.Way
	// DeclaredKeys are the keys that the specification declares, in a header or in the query, when the operations want none.
	DeclaredKeys []string
	KeyWords     string   // what the specification says of a key that goes into Authorization
	TokenWord    string   // what stands before a token in Authorization, when that is another word than Bearer
	TokenSays    string   // and what the specification says of it
	Paths        []string // of the operations, with what servers has before them
	TokenURLs    []string // where a client gets a token for client credentials
	Flows        []string // the other flows of OAuth 2.0 that the operations are declared with
	// OtherTokenURLs are the token addresses of other flows, when there is none for client credentials: a vendor mostly
	// has one address for all.
	OtherTokenURLs []contract.TokenFlow
	Operations     []contract.IndexOperation // all that the specification has
}

// Propose reads a specification for what a person would look up in it.
func Propose(data []byte, ops []contract.ScopeOperation) (*Proposal, error) {
	d, err := document(data)
	if err != nil {
		return nil, err
	}
	out := &Proposal{}
	for _, id := range slices.Sorted(maps.Keys(d.operations)) {
		out.Operations = append(out.Operations, contract.IndexOperation{ID: id, Method: d.operations[id].Method, Path: d.operations[id].Path})
	}
	for _, op := range ops {
		found, ok := d.operations[op.ID]
		if !ok {
			return nil, &UnknownOperationError{ID: op.ID, Near: d.near(op.ID)}
		}
		out.Paths = append(out.Paths, found.Path)
	}
	if out.Ways, out.KeyElsewhere, out.KeyWords, err = d.waysOf(ops); err != nil {
		return nil, err
	}
	out.Keys, _ = contract.KeysOf(out.Ways)
	if len(out.Keys) == 0 && out.KeyElsewhere == "" {
		out.DeclaredKeys = d.declaredKeys()
	}
	if out.TokenWord, out.TokenSays, err = d.tokenWord(ops); err != nil {
		return nil, err
	}
	if out.TokenURLs, out.Flows, err = d.tokenFlows(ops); err != nil {
		return nil, err
	}
	if len(out.TokenURLs) == 0 {
		out.OtherTokenURLs = d.otherTokenURLs()
	}
	form, err := d.proposeErrors(ops)
	if err != nil {
		return nil, err
	}
	out.Errors = *form
	return out, nil
}

// proposeErrors guesses the form of a vendor's errors from its specification: the schema that most errors
// of these operations have, or most of all operations, and what to write into it. What it proposes always fits
// the schema.
func (d *openAPI) proposeErrors(ops []contract.ScopeOperation) (*ErrorProposal, error) {
	var scoped []operation
	for _, op := range ops {
		scoped = append(scoped, d.operations[op.ID])
	}
	schema := ""
	for _, list := range [][]operation{scoped, slices.Collect(maps.Values(d.operations))} {
		if schema = d.commonError(list); schema != "" {
			break
		}
	}
	if schema == "" {
		return &ErrorProposal{Note: "the specification gives its errors no schema, so harness.yaml says none: true"}, nil
	}
	none := func(reason string) *ErrorProposal {
		return &ErrorProposal{Note: fmt.Sprintf("the errors have the schema %s, and no template could be made for it: %s. harness.yaml says none: true, so nothing judges their bodies: write schema and template there by hand", schema, reason)}
	}
	f := &filler{openAPI: d}
	form, err := f.fill(conj{{pointer: "errors", node: map[string]any{"$ref": schema}}}, "", 0)
	if err != nil {
		return nil, err
	}
	if form == nil {
		return none("it says of no field that it is needed, and of none that it is a message"), nil
	}
	subset, err := d.subset(nil, schema)
	if err != nil {
		return nil, err
	}
	text, err := contract.JSON(subset)
	if err != nil {
		return nil, err
	}
	doc, err := oas.Load(text, oas.UncheckedPatterns(subset))
	if err != nil {
		return none(err.Error()), nil
	}
	if err := doc.Components.Schemas[strings.TrimPrefix(schema, "#/components/schemas/")].Value.VisitJSON(form.sample); err != nil {
		reason, _, _ := strings.Cut(err.Error(), "\n")
		return none(reason), nil
	}
	out := &ErrorProposal{Schema: schema, Template: form.template}
	switch {
	case !form.says:
		out.Note = fmt.Sprintf("the template of the errors fits the schema %s, and no field of it looks like a message: put {{.Message}} where the vendor has it", schema)
	case form.guessed:
		out.Note = fmt.Sprintf("the template of the errors fits the schema %s, and some of its values are made up: compare it with an error in the vendor's documentation", schema)
	}
	return out, nil
}

// filled is a value for a schema: as a template has it, and as an answer would.
type filled struct {
	template, sample any
	says             bool // it has the message in it
	guessed          bool // something in it is only there because the schema wants it
}

// maxFill is how deep an error may nest: a list of causes can hold errors again. maxFillSteps is how much is
// looked at in all.
const (
	maxFill      = 5
	maxFillSteps = 20_000
)

type filler struct {
	*openAPI
	steps int
}

var (
	messageNames = []string{"message", "messages", "error", "errors", "detail", "details", "title", "description", "summary", "reason", "msg"}
	statusNames  = []string{"status", "code", "statuscode", "httpstatus"}
)

// fill makes a value for a schema: every field that it requires, and of the others those that say what is wrong.
// It gives nil for a schema that nothing is known to put into.
func (d *filler) fill(c conj, name string, depth int) (*filled, error) {
	s, err := d.expand(c)
	if d.steps++; err != nil || depth > maxFill || d.steps > maxFillSteps {
		return nil, err
	}
	for _, values := range [][]any{s.limits["const"], s.limits["enum"]} {
		if len(values) > 0 {
			value := values[0]
			if list, isList := value.([]any); isList && len(s.limits["const"]) == 0 {
				if len(list) == 0 {
					return nil, nil
				}
				value = list[0]
			}
			return &filled{template: value, sample: value, guessed: true}, nil
		}
	}
	plain := strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
	about := func(names []string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return plain == n || len(n) > 4 && strings.HasSuffix(plain, n) })
	}
	isList := s.items != nil || len(s.limits["type"]) > 0 && s.allows("array")
	isObject := len(s.fields) > 0 || len(s.limits["type"]) > 0 && s.allows("object")
	switch {
	case isObject:
		return d.fillObject(s, depth)
	case isList:
		item := s.items
		if item == nil {
			item = conj{}
		}
		one, err := d.fill(item, name, depth+1)
		if err != nil || one == nil {
			return nil, err
		}
		return &filled{template: []any{one.template}, sample: []any{one.sample}, says: one.says, guessed: one.guessed}, nil
	case len(s.choices) > 0:
		for _, branch := range s.choices[0].branches {
			if one, err := d.fill(branch, name, depth+1); one != nil || err != nil {
				return one, err
			}
		}
		return nil, nil
	case s.allows("string"):
		switch {
		case strings.Contains(plain, "doc"):
			return &filled{template: "{{.DocsURL}}", sample: "https://example.com"}, nil
		case about(messageNames):
			return &filled{template: "{{.Message}}", sample: "Not Found", says: true}, nil
		case about(statusNames):
			return &filled{template: "{{.Status}}", sample: "404"}, nil
		}
		return &filled{template: "{{.Message}}", sample: "Not Found", guessed: true}, nil
	case s.allows("integer") || s.allows("number"):
		return &filled{template: "{{.Status}}", sample: json.Number("404"), guessed: !about(statusNames)}, nil
	case s.allows("boolean"):
		return &filled{template: false, sample: false, guessed: true}, nil
	}
	return nil, nil
}

func (d *filler) fillObject(s *outline, depth int) (*filled, error) {
	template, sample := map[string]any{}, map[string]any{}
	out := &filled{template: template, sample: sample}
	for _, name := range slices.Sorted(maps.Keys(s.fields)) {
		field, err := d.fill(s.fields[name], name, depth+1)
		if err != nil {
			return nil, err
		}
		if field == nil && s.required[name] {
			if field, err = d.empty(s.fields[name]); err != nil {
				return nil, err
			}
		}
		// An optional field is there for what it says. One that would only be made up is not.
		if field == nil || !s.required[name] && field.guessed && !field.says {
			continue
		}
		template[name], sample[name] = field.template, field.sample
		out.says, out.guessed = out.says || field.says, out.guessed || field.guessed
	}
	if len(template) == 0 {
		return nil, nil
	}
	return out, nil
}

// empty is an object or a list with nothing in it, for a field that is required and says nothing.
func (d *filler) empty(c conj) (*filled, error) {
	s, err := d.expand(c)
	switch {
	case err != nil:
		return nil, err
	case s.allows("object"):
		return &filled{template: map[string]any{}, sample: map[string]any{}, guessed: true}, nil
	case s.allows("array"):
		return &filled{template: []any{}, sample: []any{}, guessed: true}, nil
	}
	return nil, nil
}

// commonError counts the schemas that error answers refer to.
func (d *openAPI) commonError(list []operation) string {
	count := map[string]int{}
	for _, op := range list {
		for status, response := range object(op.object["responses"]) {
			if !strings.HasPrefix(status, "4") && !strings.HasPrefix(status, "5") && status != "default" {
				continue
			}
			answer, err := d.object(response)
			if err != nil {
				continue // the pin says what is wrong with it
			}
			for media, content := range object(answer["content"]) {
				if ref, ok := object(object(content)["schema"])["$ref"].(string); ok && strings.Contains(mediaName(media), "json") && strings.HasPrefix(ref, "#/components/schemas/") {
					count[ref]++
				}
			}
		}
	}
	names := slices.SortedFunc(maps.Keys(count), func(a, b string) int { return cmp.Or(count[b]-count[a], strings.Compare(a, b)) })
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

func (d *openAPI) waysOf(ops []contract.ScopeOperation) (byOp map[string][]contract.Way, elsewhere, words string, err error) {
	subset, err := d.subset(ops, "")
	if err != nil {
		return nil, "", "", err
	}
	text, err := contract.JSON(subset)
	if err != nil {
		return nil, "", "", err
	}
	byOp, err = contract.Ways(text)
	_, elsewhere = contract.KeysOf(byOp)
	schemes := object(object(subset["components"])["securitySchemes"])
	for _, id := range slices.Sorted(maps.Keys(schemes)) {
		scheme := object(schemes[id])
		name, _ := scheme["name"].(string)
		if text, _ := scheme["description"].(string); words == "" && scheme["in"] == "header" && strings.EqualFold(name, "Authorization") {
			words = short(text)
		}
	}
	return byOp, elsewhere, words, err
}

// declaredKeys lists the keys that the whole document asks for, or else all that it declares: an operation can name another
// way to sign in only.
func (d *openAPI) declaredKeys() []string {
	schemes := object(object(d.doc["components"])["securitySchemes"])
	keys := func(ids []string) (out []string) {
		for _, id := range ids {
			scheme := object(schemes[id])
			kind, _ := scheme["type"].(string)
			name, _ := scheme["name"].(string)
			switch {
			case !strings.EqualFold(kind, "apiKey") || name == "":
			case scheme["in"] == "header":
				out = append(out, http.CanonicalHeaderKey(name))
			case scheme["in"] == "query":
				out = append(out, contract.InQuery(name))
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	security, _ := d.doc["security"].([]any)
	for _, requirement := range security {
		if out := keys(slices.Collect(maps.Keys(object(requirement)))); len(out) > 0 {
			return out
		}
	}
	return keys(slices.Collect(maps.Keys(schemes)))
}

// short makes one line of a text that somebody else wrote, for a terminal.
func short(text string) string {
	const most = 200
	text = strings.Join(strings.FieldsFunc(text, func(c rune) bool { return unicode.IsSpace(c) || !unicode.IsPrint(c) }), " ")
	if letters := []rune(text); len(letters) > most {
		return string(letters[:most]) + "..."
	}
	return text
}
