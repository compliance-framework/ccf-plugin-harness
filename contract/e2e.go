package contract

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

// PluginE2E is e2e/plugin.yaml in the plugin repo: how an end-to-end run configures the plugin.
type PluginE2E struct {
	APIVersion string      `json:"apiVersion" enum:"harness.ccf.dev/v1alpha1"`
	Kind       string      `json:"kind" enum:"PluginE2E"`
	Runs       []PluginRun `json:"runs" list:"nonempty" doc:"Every operation with use: read has to be reached by one of them"`
}

// PluginRun is one configuration of the plugin.
type PluginRun struct {
	Name   string            `json:"name" rule:"slug"`
	Rounds string            `json:"rounds,omitempty" enum:"all|first" doc:"all is the default"`
	Config map[string]string `json:"config" keys:"configkey" doc:"By the plugin's own keys. ${EMU_URL} and the other EMU_ names are filled in"`
}

// ParsePluginE2E reads an e2e/plugin.yaml.
func ParsePluginE2E(name string, data []byte) (*PluginE2E, error) {
	return parse[PluginE2E](name, data)
}

// EmuNames are the variables that tell a command where the emulator is and how to sign in.
func EmuNames() []string {
	return []string{"EMU_URL", "EMU_TOKEN", "EMU_APP_ID", "EMU_INSTALLATION_ID", "EMU_APP_KEY_FILE", "EMU_GRAPHQL_URL", "EMU_USER", "EMU_PASSWORD", "EMU_API_KEY", "EMU_CLIENT_ID", "EMU_CLIENT_SECRET", "EMU_TOKEN_URL",
		"EMU_GRPC_ENDPOINT", "EMU_CREDENTIALS_FILE", "EMU_CLIENT_KEY_FILE", "EMU_CLIENT_KEY_ID"}
}

const emuKey = "EMU_KEY_"

// EmuKeyName is the variable with the key of a header or of a parameter, such as EMU_KEY_X_API_KEY.
func EmuKeyName(name string) string {
	return emuKey + strings.ToUpper(noVariable.ReplaceAllString(name, "_"))
}

var noVariable = regexp.MustCompile(`[^A-Za-z0-9]`)

// IsEmuName tells whether a variable is one of those above.
func IsEmuName(name string) bool {
	return slices.Contains(EmuNames(), name) || strings.HasPrefix(name, emuKey)
}

var variable = regexp.MustCompile(`\$\{([^}]*)\}`)

func (e *PluginE2E) check() []Problem {
	var p problems
	seen := map[string]bool{}
	for i, r := range e.Runs {
		at := indexed("runs", i)
		if seen[r.Name] {
			p.add(at+".name", "%s is there twice", r.Name)
		}
		seen[r.Name] = true
		known := map[string]string{}
		for _, key := range slices.Sorted(maps.Keys(r.Config)) {
			if other, there := known[plainKey(key)]; there {
				p.add(at+".config", "%s", tooAlike(key, other))
			}
			known[plainKey(key)] = key
			for _, m := range variable.FindAllStringSubmatch(r.Config[key], -1) {
				if !IsEmuName(m[1]) {
					p.add(at+".config."+key, "only the EMU_ names are filled in")
				}
			}
		}
	}
	return p
}

// Expectation is one entry of expectations.json: a result that a round has to give.
type Expectation struct {
	Round    int               `json:"round" min:"1"`
	Check    string            `json:"check" rule:"label"`
	Repo     string            `json:"repo" rule:"policies"`
	Policy   string            `json:"policy" rule:"package" doc:"The package of the check's policy"`
	Labels   map[string]string `json:"labels" keys:"label" doc:"The identity labels of the subject"`
	Expect   string            `json:"expect" enum:"pass|fail"`
	Scenario string            `json:"scenario"`
}

// The assertions of an end-to-end run, in the order of the report.
func Assertions() []string {
	return []string{"evidence", "subjects", "risks", "stream-ids", "proxy", "issues"}
}

// E2EReport is e2e-report.json. It has facts, and names no owner.
type E2EReport struct {
	Result   string `json:"result" enum:"passed|failed"`
	Phase    string `json:"phase" enum:"build|assert"`
	Versions struct {
		Plugin   string            `json:"plugin"`
		Policies map[string]string `json:"policies"`
		Emulator string            `json:"emulator"`
		Harness  string            `json:"harness"`
		API      string            `json:"api"`
		Agent    string            `json:"agent"`
	} `json:"versions"`
	Rounds []struct {
		N         int      `json:"n" min:"1"`
		Run       string   `json:"run"`
		Scenarios []string `json:"scenarios"`
		Reports   string   `json:"reports"`
	} `json:"rounds"`
	Checks struct {
		Total  int `json:"total" min:"0"`
		Passed int `json:"passed" min:"0" doc:"Checks with both scenarios right"`
		Failed int `json:"failed" min:"0"`
	} `json:"checks"`
	Assertions struct {
		Evidence  E2EAssertion `json:"evidence"`
		Subjects  E2EAssertion `json:"subjects"`
		Risks     E2EAssertion `json:"risks"`
		StreamIDs E2EAssertion `json:"stream-ids"`
		Proxy     E2EAssertion `json:"proxy"`
		Issues    E2EAssertion `json:"issues"`
	} `json:"assertions"`
	Failures []E2EFailure `json:"failures"`
	Items    []struct {
		Kind string `json:"kind" enum:"operation|subject|check"`
		ID   string `json:"id"`
		Seen bool   `json:"seen"`
	} `json:"items" doc:"Every item of the plan, and whether the run saw it"`
}

// E2EAssertion is the result of one assertion.
type E2EAssertion struct {
	Result string `json:"result" enum:"pass|fail|not-run"`
	Passed int    `json:"passed" min:"0"`
	Failed int    `json:"failed" min:"0"`
}

// E2EFailure is one thing that was not as expected.
type E2EFailure struct {
	Kind     string            `json:"kind" enum:"build-failed|evidence-missing|evidence-duplicate|evidence-state|subject-template-missing|component-missing|risk-template-missing|risk-cwe|risk-missing|stream-id-changed|proxy-verdict|proxy-escape|operation-not-exercised|item-not-seen"`
	Check    string            `json:"check,omitempty"`
	Repo     string            `json:"repo,omitempty"`
	Subject  map[string]string `json:"subject,omitempty"`
	Round    int               `json:"round,omitempty"`
	Expected string            `json:"expected,omitempty"`
	Got      string            `json:"got,omitempty"`
	Facts    map[string]any    `json:"facts" doc:"What the cause can be worked out from"`
}
