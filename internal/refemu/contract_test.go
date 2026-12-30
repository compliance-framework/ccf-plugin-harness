package refemu

import (
	"os"
	"strings"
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
	if len(folder.Specs["graphql"].Index.Fields) == 0 {
		t.Error("GitHub's schema has no index")
	}
	// CC-BY-4.0, of the schema, asks for an attribution, and the MIT licence does not.
	if notice, err := os.ReadFile("spec/NOTICE"); err != nil || strings.Count(string(notice), "\n") != 1 || !strings.Contains(string(notice), "CC-BY-4.0") {
		t.Errorf("the attribution is %q, %v", notice, err)
	}
}
