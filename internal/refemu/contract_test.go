package refemu

import (
	"os"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

func TestContractAgrees(t *testing.T) {
	folder, err := contract.Open(Contract)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(folder.Specs["rest"].Index.Operations); n != 1307 {
		t.Errorf("the index has %d operations, want the 1307 of GitHub's specification", n)
	}
	tool := &specs.Tool{Dir: "."}
	if err := tool.Verify(t.Context(), false); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat("spec/NOTICE"); err == nil {
		t.Error("the MIT licence asks for no attribution file")
	}
}
