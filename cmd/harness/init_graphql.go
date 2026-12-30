package main

import (
	"context"
	"maps"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/scaffold"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

// listResolvers fills in which fields of the GraphQL schemas an emulator can have a resolver for. What is wrong with a schema,
// or keeps it from being read, is told when it is pinned.
func (e env) listResolvers(ctx context.Context, values *scaffold.Emulator, plan specs.Plan, sources string) {
	values.Resolvers = map[string][]string{}
	for _, spec := range usedSpecs(plan, values.Scope) {
		if spec.Format != contract.FormatGraphQL {
			continue
		}
		data, err := e.specTool("", sources).Download.Spec(ctx, spec.URL)
		if err != nil {
			continue
		}
		var ops []contract.ScopeOperation
		for _, op := range values.Scope.Operations {
			if op.Spec == spec.ID {
				ops = append(ops, op)
			}
		}
		if resolvers, err := specs.Resolvers(data, ops); err == nil {
			maps.Copy(values.Resolvers, resolvers)
		}
	}
}
