package scaffold

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// The form of an object stands in the baseline, and is right as it stands there.
func TestTheFormOfAnObjectInTheBaseline(t *testing.T) {
	dir := t.TempDir()
	if err := (Emulator{Plugin: "plugin-x", Module: "example.com/x", Scope: &contract.Scope{}}).Write(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "scenarios/baseline.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(data), "\nstate: {}\n", "\n", 1)
	text = regexp.MustCompile(`(?m)^#   `).ReplaceAllString(text, "")
	scenario, err := contract.ParseScenario("baseline.yaml", []byte(text))
	if err != nil || len(scenario.State["organization"]) != 1 || len(scenario.State["team"]) != 1 || scenario.State["team"][0].Repeat != 3 || scenario.State["team"][0].Object["slug"] != "team-{{n}}" {
		t.Errorf("got %+v, %v\n%s", scenario, err, text)
	}
}
