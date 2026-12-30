package contract

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// PluginE2E is e2e/plugin.yaml in the plugin repo: how an end-to-end run configures the plugin.
type PluginE2E struct {
	APIVersion string      `json:"apiVersion" enum:"harness.ccf.dev/v1alpha1" doc:"The version of the format"`
	Kind       string      `json:"kind" enum:"PluginE2E" doc:"What the file is"`
	Emulator   string      `json:"emulator,omitempty" rule:"file" doc:"The folder of the emulator's main program, from the root of the plugin's repo, for an emulator that needs more beside it, such as a host for downloads. harness policy test builds it. The default is emulator/cmd"`
	Runs       []PluginRun `json:"runs" list:"nonempty" doc:"The configurations of the plugin. Every operation with use: read has to be reached by one of them"`
}

// PluginRun is one configuration of the plugin.
type PluginRun struct {
	Name   string            `json:"name" rule:"slug" doc:"The name of the configuration, for the reports and for the label _e2e_run on its evidence"`
	Rounds string            `json:"rounds,omitempty" enum:"all|first" doc:"all runs this configuration in every round, first only in the first one and in its repeat. all is the default"`
	Config map[string]string `json:"config" keys:"configkey" doc:"By the plugin's own keys. ${EMU_URL} and the other EMU_ names are filled in"`

	Without []string `json:"without,omitempty" list:"nonempty unique" rule:"label" doc:"The checks that this configuration cannot decide, such as one on what its credential may not read. What it says of them is not judged, and another run with rounds: all has to decide them"`

	PolicyData     map[string]any      `json:"policyData,omitempty" keys:"text" doc:"What the policies read as data.<key>, over the data of their bundle: the agent's policy_data"`
	PolicyBehavior map[string][]string `json:"policyBehavior,omitempty" keys:"text" list:"unique" rule:"text" doc:"For a plugin that evaluates each bundle on some of its subjects only: the agent's policy_behavior"`
}

// Expand gives the configuration with the EMU_ names filled in. lookup says what a name stands for. A name that has
// nothing, such as the key of an App when the emulator takes tokens alone, is an error.
func (r PluginRun) Expand(lookup func(name string) (string, bool)) (map[string]string, error) {
	out := make(map[string]string, len(r.Config))
	for _, key := range slices.Sorted(maps.Keys(r.Config)) {
		var missing string
		out[key] = variable.ReplaceAllStringFunc(r.Config[key], func(match string) string {
			name := match[2 : len(match)-1]
			value, ok := lookup(name)
			if !ok && missing == "" {
				missing = name
			}
			return value
		})
		if missing != "" {
			return nil, fmt.Errorf("run %s: config.%s names %s, and the sign-in of this emulator has no such value", r.Name, key, missing)
		}
	}
	return out, nil
}

// EveryRound tells whether the configuration is for all rounds.
func (r PluginRun) EveryRound() bool { return r.Rounds != "first" }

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
	whole := slices.DeleteFunc(slices.Clone(e.Runs), func(r PluginRun) bool { return !r.EveryRound() })
	if len(whole) == 0 && len(e.Runs) > 0 {
		p.add("runs", "one of them has to be for all rounds, since a check can have its scenarios in any")
	}
	seen := map[string]bool{}
	for i, r := range e.Runs {
		at := indexed("runs", i)
		if seen[r.Name] {
			p.add(at+".name", "%s is there twice", r.Name)
		}
		seen[r.Name] = true
		for j, id := range r.Without {
			if r.EveryRound() && !slices.ContainsFunc(whole, func(other PluginRun) bool { return !slices.Contains(other.Without, id) }) {
				p.add(indexed(at+".without", j), "no run with rounds: all decides %s", id)
			}
		}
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
	Round    int               `json:"round" min:"1" doc:"The round whose evidence has to show it"`
	Check    string            `json:"check" rule:"label" doc:"The check, by its id in the plan"`
	Repo     string            `json:"repo" rule:"policies" doc:"The policy repo that the check is in"`
	Policy   string            `json:"policy" rule:"package" doc:"The package of the check's policy, which is the label _policy on the evidence"`
	Labels   map[string]string `json:"labels" keys:"label" doc:"The identity labels of the subject"`
	Expect   string            `json:"expect" enum:"pass|fail" doc:"pass wants evidence that is satisfied, fail wants evidence that is not-satisfied"`
	Scenario string            `json:"scenario" doc:"The file with the scenario, in the policy repo"`
}

// Assertions are the names of the six, in the order of the report.
func Assertions() []string {
	return []string{"evidence", "subjects", "risks", "stream-ids", "proxy", "issues"}
}

// E2EReport is e2e-report.json. It has facts, and names no owner.
type E2EReport struct {
	Result   string      `json:"result" enum:"passed|failed" doc:"passed when every assertion passed and every check is right"`
	Phase    string      `json:"phase" enum:"build|assert" doc:"Where the run ended: build when a repo did not build, and assert when everything was judged"`
	Versions E2EVersions `json:"versions" doc:"What ran"`
	Mode     string      `json:"mode" enum:"endpoint|forward" doc:"How the plugin found the vendor: endpoint at the address of the proxy, with every other one an escape, and forward at the vendor's own, for a plugin whose address is fixed"`
	Rounds   []E2ERound  `json:"rounds" doc:"One for each time that the agent ran"`
	Checks   struct {
		Total  int `json:"total" min:"0" doc:"The checks of the plan"`
		Passed int `json:"passed" min:"0" doc:"Checks with both scenarios right, in every round and configuration that judges them, and with no failure that names them, such as risk-missing"`
		Failed int `json:"failed" min:"0" doc:"The other checks. After a build that failed both numbers are 0"`
	} `json:"checks" doc:"How many checks of the plan were right"`
	Assertions E2EAssertions `json:"assertions" doc:"The outcome of each of the six assertions"`
	Failures   []E2EFailure  `json:"failures" doc:"Everything that was not as expected, in the order of the assertions"`
	Notes      []string      `json:"notes,omitempty" doc:"What is no failure and still worth knowing"`
	Items      []E2EItem     `json:"items" doc:"Every item of the plan, and whether the run saw it. Operations with use: seed are left out: only a conformance run calls them"`
}

// E2EVersions are what ran.
type E2EVersions struct {
	Plugin   string            `json:"plugin" doc:"The commit of the plugin's checkout, followed by the words with changes when it has some that are not committed; unknown when it is no git checkout. Files that git ignores are not built"`
	Policies map[string]string `json:"policies" doc:"The same for each policy repo, by its name"`
	Emulator string            `json:"emulator" doc:"The tag of the emulator's image, or the words a folder when it was built from one"`
	Harness  string            `json:"harness" doc:"The release of the harness, or unreleased"`
	API      string            `json:"api" doc:"The release of the CCF API"`
	Agent    string            `json:"agent" doc:"The release of the agent"`
}

// E2ERound is one run of the agent.
type E2ERound struct {
	N         int      `json:"n" min:"1" doc:"The round"`
	Run       string   `json:"run" doc:"The configuration, by its name in e2e/plugin.yaml"`
	Repeat    bool     `json:"repeat,omitempty" doc:"The first round again, for the ids of the evidence"`
	Scenarios []string `json:"scenarios" doc:"The scenarios that held at the same time, as check/outcome"`
	Without   []string `json:"without,omitempty" doc:"Those of them that were not judged here, because e2e/plugin.yaml has their checks under without for this configuration"`
	Reports   string   `json:"reports" doc:"The folder with the proxy's reports and the agent's log, under --out"`
}

// E2EItem is an item of the plan.
type E2EItem struct {
	Kind string `json:"kind" enum:"operation|subject|check" doc:"What the item is in the plan"`
	ID   string `json:"id" doc:"The id of an operation or a check, or the type of a subject"`
	Seen bool   `json:"seen" doc:"An operation was answered rightly at least once; a check has evidence; a subject has evidence of one of its checks"`
}

// E2EAssertions has the six.
type E2EAssertions struct {
	Evidence  E2EAssertion `json:"evidence" doc:"Each scenario gave exactly one record of evidence, with the outcome that it wants and for fail with a violation that the plan has for the check, and the agent ended without an error"`
	Subjects  E2EAssertion `json:"subjects" doc:"The API has the template of each subject type with its identity labels, one component for each subject of a scenario, and the evidence of each check belongs to it"`
	Risks     E2EAssertion `json:"risks" doc:"The API has a risk template for each violation of a check with its CWEs, and a risk for each scenario that failed as it should"`
	StreamIDs E2EAssertion `json:"stream-ids" doc:"The first round and its repeat gave evidence in the same streams, for each configuration"`
	Proxy     E2EAssertion `json:"proxy" doc:"The gate on the proxy's reports holds for every round, every operation with use: read was exercised in one of them, and each that has pages beyond the first"`
	Issues    E2EAssertion `json:"issues" doc:"Every item of the plan was seen"`
}

// Of gives one of them by its name.
func (a *E2EAssertions) Of(name string) *E2EAssertion {
	return map[string]*E2EAssertion{"evidence": &a.Evidence, "subjects": &a.Subjects, "risks": &a.Risks, "stream-ids": &a.StreamIDs, "proxy": &a.Proxy, "issues": &a.Issues}[name]
}

// E2EAssertion is the result of one assertion.
type E2EAssertion struct {
	Result string `json:"result" enum:"pass|fail|not-run" doc:"fail also when there was nothing to judge; not-run after a build that failed"`
	Passed int    `json:"passed" min:"0" doc:"How many things were judged and right"`
	Failed int    `json:"failed" min:"0" doc:"How many failures below belong to it"`
}

// E2EFailure is one thing that was not as expected.
type E2EFailure struct {
	Kind     string            `json:"kind" enum:"build-failed|agent-failed|evidence-missing|evidence-duplicate|evidence-state|evidence-violation|evidence-other-subject|scenario-not-applied|subject-template-missing|component-missing|risk-template-missing|risk-cwe|risk-missing|stream-id-changed|proxy-verdict|proxy-escape|operation-not-exercised|page-not-followed|gate|item-not-seen" doc:"What went wrong"`
	Reason   string            `json:"reason,omitempty" enum:"token|credential|errors|coverage" doc:"Only for the kind gate: which part of the gate failed"`
	Check    string            `json:"check,omitempty" doc:"The check that it is about"`
	Repo     string            `json:"repo,omitempty" doc:"The repo that does not build, or the policy repo of the check"`
	Subject  map[string]string `json:"subject,omitempty" doc:"The identity labels of the subject"`
	Round    int               `json:"round,omitempty" doc:"The round in which it was seen first; absent when it is about the whole run"`
	Expected string            `json:"expected,omitempty" doc:"What had to be there"`
	Got      string            `json:"got,omitempty" doc:"What was there"`
	Facts    map[string]any    `json:"facts" doc:"What the cause can be worked out from. They differ by the kind; for evidence they are the scenario, whether the emulator had what it writes, the worst verdict of each operation that the check decides by, and the last errors of the agent"`
}

// ParseE2EReport reads an e2e-report.json.
func ParseE2EReport(name string, data []byte) (*E2EReport, error) {
	return parse[E2EReport](name, data)
}

// ParseExpectations reads an expectations.json.
func ParseExpectations(name string, data []byte) (*[]Expectation, error) {
	return parse[[]Expectation](name, data)
}
