package refaws

import (
	"os"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

// The files agree with each other and with the model that they are from.
func TestContract(t *testing.T) {
	folder, err := contract.Open(Contract)
	if err != nil {
		t.Fatal(err)
	}
	model, err := os.ReadFile("model/locker.json")
	if err != nil {
		t.Fatal(err)
	}
	spec := folder.Specs["locker"]
	if spec.Source.SHA256 != contract.Sum(model) {
		t.Errorf("spec.lock has another model than model/locker.json, whose SHA-256 is %s: run harness spec pin", contract.Sum(model))
	}
	derived, err := specs.Derive(model, folder.Scope.Operations, "")
	if err != nil {
		t.Fatal(err)
	}
	if string(derived.Subset) != string(spec.SubsetData) {
		t.Error("the subset is another one than the model gives")
	}
}
