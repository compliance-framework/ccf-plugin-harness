package graphql

import (
	"crypto/sha256"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"

	"github.com/compliance-framework/ccf-plugin-harness/internal/query"
)

// textOf sums up the text of a query, so that a client that writes its values into it, or asks for several objects under
// aliases, has the same text for each of them. The cursors do not count either: a first page is often asked for without one.
func textOf(call *query.Call) string {
	parts := []string{selected(call.Operation.SelectionSet)}
	for _, f := range call.Document.Fragments {
		parts = append(parts, "fragment "+f.Name+" "+f.TypeCondition+selected(f.SelectionSet))
	}
	slices.Sort(parts[1:])
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return string(sum[:])
}

func selected(set ast.SelectionSet) string {
	var out []string
	for _, s := range set {
		switch s := s.(type) {
		case *ast.Field:
			var arguments []string
			for _, a := range s.Arguments {
				switch {
				case a.Name == "after" || a.Name == "before":
				case (a.Name == "first" || a.Name == "last") && a.Value.Kind == ast.IntValue:
					arguments = append(arguments, a.Name+":"+a.Value.Raw)
				default:
					arguments = append(arguments, a.Name)
				}
			}
			slices.Sort(arguments)
			out = append(out, s.Name+"("+strings.Join(arguments, " ")+")"+selected(s.SelectionSet))
		case *ast.InlineFragment:
			out = append(out, "on "+s.TypeCondition+selected(s.SelectionSet))
		case *ast.FragmentSpread:
			out = append(out, "..."+s.Name)
		}
	}
	if len(out) == 0 {
		return ""
	}
	slices.Sort(out)
	return "{" + strings.Join(slices.Compact(out), " ") + "}"
}
