package specs

import (
	"os"
	"regexp"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Somebody copies the plans of the README, so each of them has to be one.
func TestThePlansOfTheReadme(t *testing.T) {
	text, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	plans := 0
	for _, block := range regexp.MustCompile("(?s)```yaml\n(.*?)```").FindAllSubmatch(text, -1) {
		if !regexp.MustCompile(`(?m)^kind: PluginScope$`).Match(block[1]) {
			continue
		}
		plans++
		m, err := contract.ParseManifest("scope.yaml", block[1])
		if err != nil {
			t.Errorf("plan %d: %v", plans, err)
			continue
		}
		if _, err := Project(Plan{Manifest: m, Commit: "1111111111111111111111111111111111111111", SHA256: contract.Sum(block[1])}, nil, nil); err != nil {
			t.Errorf("%s: %v", m.Metadata.Name, err)
		}
	}
	if plans == 0 {
		t.Error("the README has no plan")
	}
}
