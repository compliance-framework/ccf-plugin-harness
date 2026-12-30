package tools

import (
	"os"
	"strings"
	"testing"
)

// The image says of every tool whether its licence is there.
func TestLicences(t *testing.T) {
	data, err := os.ReadFile("../../e2e/stack/tools.yaml")
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	there, missing, _ := strings.Cut(string(Licences(pinned)), "\nMissing:\n")
	for _, tool := range pinned {
		in, out := there, missing
		if tool.Licence == nil {
			in, out = missing, there
		}
		if program := "/tools/" + tool.Name + " " + tool.Version; !strings.Contains(in, program) || strings.Contains(out, program) {
			t.Errorf("%s stands in the wrong part, or in none", tool.Name)
		}
	}
}
