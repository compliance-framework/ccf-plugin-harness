package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWithWitness(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "plugin-example-policies", "policies")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "late.rego"), []byte("package compliance_framework.late\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	to, err := WithWitness(folder, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(to, folder) {
		t.Errorf("the copy is %s, and a plugin that looks for a part of %s would not find it", to, folder)
	}
	for _, name := range []string{"late.rego", "harness_witness.rego"} {
		if _, err := os.Stat(filepath.Join(to, name)); err != nil {
			t.Error(err)
		}
	}
	if list, err := os.ReadDir(folder); err != nil || len(list) != 1 {
		t.Errorf("the folder itself has %v now, %v", list, err)
	}
	if _, err := WithWitness(to, t.TempDir()); err == nil {
		t.Error("a folder that has such a file is taken")
	}
}
