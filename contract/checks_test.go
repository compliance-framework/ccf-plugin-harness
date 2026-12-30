package contract

import (
	"os"
	"strings"
	"testing"
)

// Two checks with one id would be counted twice, and nothing could tell their scenarios apart.
func TestACheckThatIsThereTwice(t *testing.T) {
	data, err := os.ReadFile("testdata/good/github-settings.scope.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	const start = "\nchecks:\n"
	from := strings.Index(text, start) + len(start)
	to := from + 1 + strings.Index(text[from+1:], "\n  - id: ") + 1
	_, err = ParseManifest("scope.yaml", []byte(text[:from]+text[from:to]+text[from:]))
	if err == nil || !strings.Contains(err.Error(), "checks[1].id: ") || !strings.Contains(err.Error(), " is there twice") {
		t.Errorf("got %v", err)
	}
}

func TestNamesOfAViolation(t *testing.T) {
	c := Check{Violations: []CheckViolation{{ID: "a"}, {ID: "b"}}}
	for _, tc := range []struct {
		reported []string
		want     bool
	}{{nil, false}, {[]string{"c"}, false}, {[]string{"c", "b"}, true}} {
		if got := c.Names(tc.reported); got != tc.want {
			t.Errorf("%v: %v", tc.reported, got)
		}
	}
}
