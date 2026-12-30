package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec/graphql"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/hostmap"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

// readsOf finds, by operation, the fields of its answers that the plan's policies read. The plan has their paths in the
// input of a policy, such as users[].attributes.mfa. The first step there is a name that the plugin gives, and what
// follows is taken for the vendor's. A path that fits no field is told: nobody can say then whether it was missing.
func (e env) readsOf(folder *contract.Folder, plan *specs.Plan) (map[string][]string, error) {
	if plan == nil {
		return nil, nil
	}
	routes, err := hostmap.New(folder)
	if err != nil {
		return nil, err
	}
	reads := map[string][]string{}
	for _, subject := range plan.Subjects {
		for _, field := range subject.Fields {
			names := strings.Split(strings.ReplaceAll(field.Path, "[]", ""), ".")
			known, fits := false, false
			for _, id := range field.From {
				op, _ := folder.Scope.Operation(id)
				i := slices.IndexFunc(routes, func(r hostmap.Route) bool { return r.Spec == op.Spec })
				if i < 0 {
					continue
				}
				var places func(op string, names []string) []string
				switch c := routes[i].Codec.(type) {
				case *graphql.Codec:
					places = c.Reads
				case interface {
					Places(op string, names []string) []string
				}:
					places = c.Places
				default:
					continue
				}
				known = true
				for _, at := range places(id, names[min(1, len(names)-1):]) {
					if fits = true; !slices.Contains(reads[id], at) {
						reads[id] = append(reads[id], at)
					}
				}
			}
			if known && !fits && slices.ContainsFunc(field.From, contract.IsGraphQL) {
				fmt.Fprintf(e.stderr, "harness: note: the plan reads %s from %s, and nothing that the scope lists there has such a field: nothing tells whether it was there. When the vendor has it, the fields of the operation in the plan have to lead to it\n", field.Path, strings.Join(field.From, ", "))
			} else if known && !fits {
				fmt.Fprintf(e.stderr, "harness: note: the plan reads %s from %s, and the specification declares no such field in an answer: nothing tells whether it was there. When the vendor has it, correct a copy of the specification in the repo of the plan, and name that file in the plan\n", field.Path, strings.Join(field.From, ", "))
			}
		}
	}
	return reads, nil
}
