package conformance

import (
	"os"
	"slices"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

func TestMain(m *testing.M) { offline.Main(m) }

// Every operation has a binding and a case, but for the token exchange, which go-github's transport calls.
func TestEveryOperationIsDriven(t *testing.T) {
	folder, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("cases.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cases, err := contract.ParseCases("cases.yaml", data)
	if err != nil {
		t.Fatal(err)
	}
	s := Suite()
	for _, op := range folder.Scope.Operations {
		_, written := cases.Operations[op.ID]
		if want := op.Use != contract.UseAuth; (s.Bindings[op.ID] != nil) != want || written != want {
			t.Errorf("%s: a binding %v and a case %v, want %v", op.ID, s.Bindings[op.ID] != nil, written, want)
		}
	}
	if n := len(folder.Scope.Operations); len(s.Bindings) != n-1 || len(cases.Operations) != n-1 {
		t.Errorf("%d bindings and %d cases for %d operations", len(s.Bindings), len(cases.Operations), n)
	}
	if slices.ContainsFunc(folder.Scope.Operations, func(op contract.ScopeOperation) bool { return op.Use == contract.UseSeed }) {
		t.Error("the reference emulator is read only")
	}
}
