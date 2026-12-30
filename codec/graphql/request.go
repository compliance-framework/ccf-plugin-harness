package graphql

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/gqlerror"
	"github.com/vektah/gqlparser/v2/validator"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/query"
)

// maxFindings is how many findings one document can give.
const maxFindings = 20

// CheckRequest implements codec.Codec.
func (c *Codec) CheckRequest(req *codec.Request, m codec.Match) []codec.Finding {
	if m.Status != codec.Scoped {
		return nil
	}
	out := codec.CheckAuth(req.Header, c.signIn, m.Op, false)
	switch media := req.Header.Get("Content-Type"); {
	case media == "":
		out = append(out, codec.Finding{Kind: contract.ReqContentType, At: "header/content-type", Rule: "is missing"})
	case !codec.IsJSON(media):
		out = append(out, codec.Finding{Kind: contract.ReqContentType, At: "header/content-type", Rule: "is not JSON"})
	}
	if c.path != "" && strings.TrimSuffix(req.Path, "/") == c.path && req.Path != c.path {
		out = append(out, codec.Finding{Kind: contract.ReqParamInvalid, At: "path", Rule: "has a slash at its end, and the declared path is " + c.path})
	}
	calls, batch, err := query.Read(req.Body)
	if err != nil {
		return append(out, codec.Finding{Kind: contract.ReqQueryInvalid, At: "body", Rule: "is not a GraphQL document"})
	}
	if batch {
		return append(out, codec.Finding{Kind: contract.ReqQueryInvalid, At: "body", Rule: "a batch of documents is not supported"})
	}
	_, problems := c.prepare(calls[0])
	for _, p := range problems {
		kind := contract.ReqQueryInvalid
		if p.Variable {
			kind = contract.ReqVariableInvalid
		}
		if f := (codec.Finding{Kind: kind, At: p.At, Rule: p.Rule}); !slices.Contains(out, f) && len(out) < maxFindings {
			out = append(out, f)
		}
	}
	return out
}

// prepare validates a call against the subset, and gives its variables as their types have them. They count only
// when there is no problem.
func (c *Codec) prepare(call *query.Call) (variables map[string]any, problems []query.Problem) {
	problems = slices.Clone(call.Problems)
	for _, e := range c.broken(call) {
		at := "body/query"
		if len(e.Locations) > 0 {
			at = fmt.Sprintf("body/query/%d:%d", e.Locations[0].Line, e.Locations[0].Column)
		}
		problems = append(problems, query.Problem{At: at, Rule: "breaks GraphQL's rule " + e.Rule}) // its text can hold a value
	}
	each(call, func(s ast.Selection) bool {
		var directives ast.DirectiveList
		switch s := s.(type) {
		case *ast.InlineFragment:
			directives = s.Directives
		case *ast.FragmentSpread:
			directives = s.Directives
		}
		if d := directives.ForName("defer"); d != nil { // the parser knows it, and says nothing
			problems = append(problems, query.Problem{At: fmt.Sprintf("body/query/%d:%d", d.Position.Line, d.Position.Column), Rule: "@defer is not supported"})
		}
		return true
	})
	if len(problems) > 0 { // a type can be one that nobody knows
		return nil, problems
	}
	variables, problems = call.Coerce(c.schema)
	if len(problems) > 0 {
		return nil, problems
	}
	for _, field := range withArguments(call, variables) {
		if _, wrong := query.Arguments(c.schema, field.Definition, field, variables); len(wrong) > 0 {
			for _, p := range wrong {
				problems = append(problems, query.Problem{At: "body/query/" + p.At, Rule: p.Rule, Variable: true})
			}
		}
	}
	return variables, problems
}

// broken lists where a document breaks the rules of GraphQL. A document can have other operations than the one that is
// sent. The scope does not have to know what they ask, so of them only what no scope would mend counts.
func (c *Codec) broken(call *query.Call) gqlerror.List {
	all := validator.ValidateWithRules(c.schema, call.Document, nil)
	if len(all) == 0 || len(call.Document.Operations) == 1 {
		return all
	}
	sent := &ast.QueryDocument{Operations: ast.OperationList{call.Operation}}
	each(call, func(s ast.Selection) bool {
		if spread, is := s.(*ast.FragmentSpread); is && call.Fragment(spread.Name) != nil {
			sent.Fragments = append(sent.Fragments, call.Fragment(spread.Name))
		}
		return true
	})
	mine := validator.ValidateWithRules(c.schema, sent, nil)
	nowhere := c.nowhere(call.Document)
	return slices.DeleteFunc(all, func(e *gqlerror.Error) bool {
		switch e.Rule {
		case "UniqueOperationNames", "LoneAnonymousOperation", "UniqueFragmentNames", "NoUnusedFragments":
			return false // these are of the whole document
		case "FieldsOnCorrectType":
			if len(e.Locations) > 0 && nowhere[e.Locations[0]] {
				return false
			}
		}
		return !slices.ContainsFunc(mine, func(m *gqlerror.Error) bool {
			return m.Rule == e.Rule && slices.Equal(m.Locations, e.Locations)
		})
	})
}

// nowhere gives the places of the fields that the whole specification lacks, and not the subset alone.
func (c *Codec) nowhere(document *ast.QueryDocument) map[gqlerror.Location]bool {
	out := map[gqlerror.Location]bool{}
	var look func(kind string, set ast.SelectionSet)
	look = func(kind string, set ast.SelectionSet) {
		if c.index.Kinds[kind] == "" {
			return // of a type that nobody knows nothing is known
		}
		for _, s := range set {
			switch s := s.(type) {
			case *ast.Field:
				gives := base(c.index.Fields[kind+"."+s.Name])
				if gives == "" && !strings.HasPrefix(s.Name, "__") {
					out[gqlerror.Location{Line: s.Position.Line, Column: s.Position.Column}] = true
				}
				look(gives, s.SelectionSet)
			case *ast.InlineFragment:
				look(cmp.Or(s.TypeCondition, kind), s.SelectionSet)
			}
		}
	}
	for _, o := range document.Operations {
		look(c.index.Roots[string(o.Operation)], o.SelectionSet)
	}
	for _, f := range document.Fragments {
		look(f.TypeCondition, f.SelectionSet)
	}
	return out
}

// each goes through what the operation of a call selects, and through each fragment that it uses once. visit says
// whether to go on below a selection.
func each(call *query.Call, visit func(ast.Selection) bool) {
	visited := map[string]bool{}
	var collect func(ast.SelectionSet)
	collect = func(set ast.SelectionSet) {
		for _, s := range set {
			if f, is := s.(*ast.FragmentSpread); is && visited[f.Name] {
				continue
			}
			if !visit(s) {
				continue
			}
			switch s := s.(type) {
			case *ast.Field:
				collect(s.SelectionSet)
			case *ast.InlineFragment:
				collect(s.SelectionSet)
			case *ast.FragmentSpread:
				visited[s.Name] = true
				if f := call.Fragment(s.Name); f != nil {
					collect(f.SelectionSet)
				}
			}
		}
	}
	collect(call.Operation.SelectionSet)
}

// withArguments lists the fields with arguments that a call does not skip. The rules of GraphQL look at each value in
// them alone, and not at what comes together: a variable without a value where one is needed, or a number out of range.
func withArguments(call *query.Call, variables map[string]any) []*ast.Field {
	var out []*ast.Field
	each(call, func(s ast.Selection) bool {
		switch s := s.(type) {
		case *ast.Field:
			if query.Skipped(s.Directives, variables) {
				return false
			}
			if len(s.Arguments) > 0 && s.Definition != nil {
				out = append(out, s)
			}
		case *ast.InlineFragment:
			return !query.Skipped(s.Directives, variables)
		case *ast.FragmentSpread:
			return !query.Skipped(s.Directives, variables)
		}
		return true
	})
	return out
}
