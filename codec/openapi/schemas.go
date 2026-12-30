package openapi

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// noContext is for library calls that take a context and do nothing that could be cancelled.
var noContext = context.Background()

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

// findings collects what is wrong in one message.
type findings struct{ list []codec.Finding }

var listIndex = regexp.MustCompile(`/[0-9]+(/|$)`)

// add leaves out a finding that is there already for another item of the same list, because the hundred
// items of a page have the same fault.
func (f *findings) add(kind, at, rule string) {
	plain := func(at string) string {
		return listIndex.ReplaceAllString(listIndex.ReplaceAllString(at, "/#$1"), "/#$1")
	}
	same := func(o codec.Finding) bool { return o.Kind == kind && o.Rule == rule && plain(o.At) == plain(at) }
	if !slices.ContainsFunc(f.list, same) {
		f.list = append(f.list, codec.Finding{Kind: kind, At: at, Rule: rule})
	}
}

// parameterErrors adds the rules that a parameter breaks. The text of the library's error holds the value
// and the schema, so it is never used.
func (f *findings) parameterErrors(at string, err error) {
	found := leaves(err)
	if len(found) == 0 { // it could not be decoded as its schema's type
		f.add(contract.ReqParamInvalid, at, "type")
	}
	for _, e := range found {
		f.add(contract.ReqParamInvalid, at, rule(e))
	}
}

// rule names the keyword that a value breaks, with what the specification has there, such as "minimum: 1". That comes from
// the specification, and not from the value, so it is said at every log level.
func rule(e *openapi3.SchemaError) string {
	name, limit := cmp.Or(e.SchemaField, "schema"), ""
	switch s := e.Schema; {
	case s == nil:
	case name == "minimum" && s.Min != nil:
		limit = fmt.Sprint(*s.Min)
	case name == "maximum" && s.Max != nil:
		limit = fmt.Sprint(*s.Max)
	case name == "minLength":
		limit = fmt.Sprintf("%d characters", s.MinLength)
	case name == "maxLength" && s.MaxLength != nil:
		limit = fmt.Sprintf("%d characters", *s.MaxLength)
	case name == "minItems":
		limit = fmt.Sprint(s.MinItems)
	case name == "maxItems" && s.MaxItems != nil:
		limit = fmt.Sprint(*s.MaxItems)
	case name == "pattern" || name == "format":
		limit = map[string]string{"pattern": s.Pattern, "format": s.Format}[name]
	case name == "type" && s.Type != nil:
		limit = strings.Join(s.Type.Slice(), " or ")
	case name == "enum":
		limit = "one of " + oneOf(s.Enum)
	}
	if limit == "" {
		return name
	}
	return name + ": " + printable(limit, 200)
}

// oneOf lists the first values of an enum.
func oneOf(values []any) string {
	const most = 10
	var out []string
	for _, v := range values[:min(len(values), most)] {
		if v == nil {
			v = "null"
		}
		out = append(out, printable(fmt.Sprint(v), 40))
	}
	if more := len(values) - most; more > 0 {
		return fmt.Sprintf("%s and %d more", strings.Join(out, ", "), more)
	}
	return strings.Join(out, ", ")
}

// printable is a text of somebody else's specification for one line of a terminal.
func printable(text string, most int) string {
	letters := []rune(strings.Map(func(c rune) rune {
		if unicode.IsPrint(c) {
			return c
		}
		return ' '
	}, text))
	if len(letters) > most {
		return string(letters[:most]) + "..."
	}
	return string(letters)
}

// leaves finds the innermost schema errors. All parts of an allOf have to hold, so what broke in one is
// reported as such; for oneOf and anyOf the branches say nothing, and the choice itself is reported.
func leaves(err error) []*openapi3.SchemaError {
	switch e := err.(type) { //nolint:errorlint // it looks at one level after the other
	case nil:
		return nil
	case openapi3.MultiError:
		var out []*openapi3.SchemaError
		for _, one := range e {
			out = append(out, leaves(one)...)
		}
		return out
	case *openapi3.SchemaError:
		if e.SchemaField != "oneOf" && e.SchemaField != "anyOf" && e.SchemaField != "not" {
			if inner := leaves(e.Origin); len(inner) > 0 {
				return inner
			}
		}
		return []*openapi3.SchemaError{e}
	case *openapi3filter.RequestError:
		return leaves(e.Err)
	}
	return leaves(errors.Unwrap(err))
}

type mode openapi3.SchemaValidationOption

var (
	asRequest  = mode(openapi3.VisitAsRequest())
	asResponse = mode(openapi3.VisitAsResponse())
)

// schemas validates values by the schemas of one document.
type schemas struct {
	options []openapi3.SchemaValidationOption
	v31     bool
}

func newSchemas(doc *openapi3.T) schemas {
	s := schemas{v31: doc.IsOpenAPI31OrLater(), options: []openapi3.SchemaValidationOption{
		openapi3.MultiErrors(),
		openapi3.WithStringFormatValidators(map[string]openapi3.StringFormatValidator{
			"uuid":  openapi3.NewRegexpFormatValidator(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`),
			"uri":   openapi3.NewCallbackValidator(isURI),
			"email": openapi3.NewCallbackValidator(isEmail),
		}),
	}}
	return s
}

func isURI(s string) error {
	if u, err := url.Parse(s); err != nil || u.Scheme == "" {
		return errors.New("not a URI")
	}
	return nil
}

func isEmail(s string) error {
	if a, err := mail.ParseAddress(s); err != nil || a.Address != s {
		return errors.New("not an address")
	}
	return nil
}

func (s schemas) validate(schema *openapi3.Schema, value any, as mode) error {
	options := append(slices.Clone(s.options), openapi3.SchemaValidationOption(as))
	if s.v31 {
		options = append(options, openapi3.EnableJSONSchema2020())
	}
	return schema.VisitJSON(value, options...)
}

// check compares a body with its schema, and lists the fields that the schema does not declare.
func (s schemas) check(f *findings, schema *openapi3.Schema, value any, as mode, invalid, undeclared string) {
	parents := map[string]bool{}
	s.walk([]*openapi3.Schema{schema}, value, "", as, func(at string) {
		parents[at[:strings.LastIndex(at, "/")]] = true
		f.add(undeclared, at, "is not declared")
	})
	err := s.validate(schema, value, as)
	found := leaves(err)
	if err != nil && len(found) == 0 {
		f.add(invalid, "body", "schema")
	}
	for _, e := range found {
		at := ""
		for _, step := range e.JSONPointer() {
			at += "/" + oas.Escape(step)
		}
		if (e.SchemaField == "properties" || e.SchemaField == "additionalProperties") && parents[at] {
			continue // the walk has reported the field by its name
		}
		f.add(invalid, cmp.Or(at, "body"), rule(e))
	}
}

// walk calls found for every field of a value that none of the schemas declares. The value has to fit
// all of them.
func (s schemas) walk(all []*openapi3.Schema, value any, at string, as mode, found func(at string)) {
	switch value := value.(type) {
	case []any:
		d := s.declared(all, value, as)
		if len(d.items) == 0 {
			return
		}
		for i, e := range value {
			s.walk(d.items, e, at+"/"+strconv.Itoa(i), as, found)
		}
	case map[string]any:
		d := s.declared(all, value, as)
		for _, name := range sortedKeys(value) {
			at := at + "/" + oas.Escape(name)
			switch {
			case d.fields[name] != nil:
				s.walk(d.fields[name], value[name], at, as, found)
			case len(d.values) > 0:
				s.walk(d.values, value[name], at, as, found)
			case !d.open && (len(d.fields) > 0 || d.closed):
				found(at)
			}
		}
	}
}

// declaration is what schemas say of the parts of a value.
type declaration struct {
	fields map[string][]*openapi3.Schema
	items  []*openapi3.Schema
	values []*openapi3.Schema // additionalProperties, when it is a schema
	open   bool               // any other field is allowed in so many words
	closed bool               // additionalProperties: false
}

func (s schemas) declared(all []*openapi3.Schema, value any, as mode) *declaration {
	d := &declaration{fields: map[string][]*openapi3.Schema{}}
	for _, schema := range all {
		s.collect(d, schema, value, as, 0)
	}
	return d
}

func (s schemas) collect(d *declaration, schema *openapi3.Schema, value any, as mode, depth int) {
	if schema == nil || depth > 50 {
		return
	}
	for name, field := range schema.Properties {
		d.fields[name] = append(d.fields[name], field.Value)
	}
	if schema.Items != nil {
		d.items = append(d.items, schema.Items.Value)
	}
	if extra := schema.AdditionalProperties; extra.Schema != nil {
		d.values = append(d.values, extra.Schema.Value)
	} else if extra.Has != nil {
		d.open, d.closed = d.open || *extra.Has, d.closed || !*extra.Has
	}
	d.open = d.open || len(schema.PatternProperties) > 0
	for _, part := range schema.AllOf {
		s.collect(d, part.Value, value, as, depth+1)
	}
	for _, branches := range []openapi3.SchemaRefs{schema.OneOf, schema.AnyOf} {
		if branch := s.branch(d, branches, value, as); branch != nil {
			s.collect(d, branch, value, as, depth+1)
		}
	}
}

// branch chooses the part of a oneOf or anyOf that a value is judged by: the first that accepts it and
// declares all its fields, or else the first that accepts it. Several can accept a value, because a
// schema accepts fields that it does not declare.
func (s schemas) branch(d *declaration, branches openapi3.SchemaRefs, value any, as mode) *openapi3.Schema {
	var first *openapi3.Schema
	for _, b := range branches {
		if s.validate(b.Value, value, as) != nil {
			continue
		}
		complete := true
		s.walk([]*openapi3.Schema{b.Value}, value, "", as, func(at string) {
			complete = complete && d.fields[oas.Unescape(at[1:])] != nil // the schema around the choice can declare it
		})
		if complete {
			return b.Value
		}
		if first == nil {
			first = b.Value
		}
	}
	return first
}
