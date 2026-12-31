package specs

import (
	"errors"
	"fmt"
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Plan is a plugin's scope.yaml with what names this version of it.
type Plan struct {
	*contract.Manifest
	Commit string // of the repo that holds the plan
	SHA256 string // of the file
}

// Project copies into a scope what the emulator needs of the plan.
//
// Without operations that is the whole emulator part. With operations it is what one emulator issue
// adds: the operations named are written as the plan has them now, those that have (the scope so far)
// stay as they are, because an operation that the plan changed has an issue of its own, and one that the
// plan no longer has goes. An empty list names none.
func Project(plan Plan, have *contract.Scope, operations *[]string) (*contract.Scope, error) {
	if plan.Emulator == nil {
		return nil, fmt.Errorf("the plan of %s has no emulator", plan.Metadata.Name)
	}
	if have != nil && have.Plugin != plan.Metadata.Name {
		return nil, fmt.Errorf("the scope is of %s and the plan of %s", have.Plugin, plan.Metadata.Name)
	}
	if operations != nil {
		for _, id := range *operations {
			if !slices.ContainsFunc(plan.Emulator.Operations, func(op contract.ManifestOperation) bool { return op.ID == id }) {
				return nil, fmt.Errorf("the plan has no operation %s", id)
			}
		}
	}
	out := &contract.Scope{
		APIVersion: "harness.ccf.dev/v1alpha1", Kind: "EmulatorScope", Plugin: plan.Metadata.Name,
		Manifest:   contract.ScopeSource{Commit: plan.Commit, SHA256: plan.SHA256},
		Operations: []contract.ScopeOperation{}, Auth: []string{}, Faults: plan.Emulator.Faults,
	}
	for _, op := range plan.Emulator.Operations {
		switch old, there := have.Operation(op.ID); {
		case operations == nil || slices.Contains(*operations, op.ID):
			out.Operations = append(out.Operations, op.ScopeOperation)
		case there:
			out.Operations = append(out.Operations, old)
		}
	}
	var pending []string
	for _, a := range plan.Vendor.Auth {
		if err := errors.Join(unsupportedFlow(a), unsupportedJWT(a)); err != nil {
			return nil, err
		}
		if a.Kind == contract.AuthSigV4 && !slices.ContainsFunc(plan.Vendor.Specs, func(s contract.ManifestSpec) bool { return s.Format == contract.FormatSmithy }) {
			return nil, fmt.Errorf("vendor.auth: %s is how clients of AWS sign in, and the plan has no specification of the format %s, in which AWS publishes its APIs", a.Kind, contract.FormatSmithy)
		}
		if a.Exchange != "" {
			if _, there := out.Operation(a.Exchange); !there {
				pending = append(pending, a.Kind) // nothing could answer its exchange yet
				continue
			}
			if out.Requests.TokenExchange == nil {
				out.Requests.TokenExchange = map[string]string{}
			}
			out.Requests.TokenExchange[a.Kind] = a.Exchange
		}
		out.Auth = append(out.Auth, a.Kind)
	}
	if len(out.Auth) == 0 {
		out.AuthPending = pending
	}
	data, err := contract.JSON(out)
	if err != nil {
		return nil, err
	}
	return contract.ParseScope("the scope of "+out.Plugin, data) // the plan can name what the harness does not have
}
