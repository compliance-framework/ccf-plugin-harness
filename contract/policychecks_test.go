package contract

import (
	"os"
	"strings"
	"testing"
)

// The file that docs/policy-check.md shows is one that a person wrote.
func TestChecksThatAPersonWrote(t *testing.T) {
	data, err := os.ReadFile("../examples/policy-check/scenarios/checks.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParsePolicyChecks("checks.json", data)
	if err != nil || !c.ByHand() {
		t.Fatalf("got %+v, %v", c, err)
	}
	page, err := os.ReadFile("../docs/policy-check.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "```json\n"+string(data)+"```\n") {
		t.Error("docs/policy-check.md shows another file")
	}
	const entry = `{ "id": "org_settings_reviewed",`
	_, rest, _ := strings.Cut(string(data), entry)
	rest, _, _ = strings.Cut(rest, "\n")
	for _, tc := range [][3]string{
		// A label that tells subjects apart cannot be one that says the same of all of them.
		{`["type"]`, `["type", "organization"]`, "checks.json: subjects[0].labels[1]: organization tells one organization from another, by its identityLabels"},
		{entry, `{ "id": "copied",` + rest + ",\n    " + entry, "checks.json: checks[1].package: compliance_framework.org_settings_reviewed is the policy of copied already"},
	} {
		if _, err := ParsePolicyChecks("checks.json", []byte(strings.Replace(string(data), tc[0], tc[1], 1))); err == nil || err.Error() != tc[2] {
			t.Errorf("got %v, want %s", err, tc[2])
		}
	}
}
