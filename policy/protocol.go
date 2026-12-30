// Package policy finds out what a policy makes of a scenario, with the plugin and the CCF agent as they ship. It plays the
// few routes of the CCF API that an agent calls in one run, keeps what comes, has the policies evaluated again by
// harness-policy, and compares.
//
// The evaluation is never trusted blindly: it is done at the time of each piece of evidence first, and has to give what was
// sent. Only then does the outcome at another time count.
package policy

import (
	"context"
	"encoding/json"
	"time"
)

// Protocol is the version of what harness-policy reads and writes. Its own copy of these types is in policycheck, which is
// a module of its own: neither can import the other without OPA in the go.mod of every emulator. A test holds them equal.
const Protocol = 6

// Program is the name of the evaluator's program.
const Program = "harness-policy"

// About is what `harness-policy version` writes.
type About struct {
	Protocol  int    `json:"protocol"`
	Version   string `json:"version"`   // the release, or empty
	Commit    string `json:"commit"`    // the commit of a build in a clone, or empty
	Evaluator string `json:"evaluator"` // the version of the module with pkg/policyeval
	OPA       string `json:"opa"`
}

// Request is what the program reads from its standard input.
type Request struct {
	Protocol    int                        `json:"protocol"`
	Bundles     map[string][]byte          `json:"bundles"`     // a tar or a gzipped tar, by a name of the caller's
	Documents   map[string]json.RawMessage `json:"documents"`   // inputs and policy data, likewise
	Evaluations []Evaluation               `json:"evaluations"` // none: only what is in the bundles is asked
}

// Evaluation is one bundle on one input, at one or more times.
type Evaluation struct {
	Bundle string      `json:"bundle"`
	Input  string      `json:"input"`
	Data   string      `json:"data"` // empty when there is no policy data
	Times  []time.Time `json:"times"`
}

// Response is what the program writes to its standard output.
type Response struct {
	About
	Bundles     map[string]Bundle `json:"bundles"`
	Evaluations [][]Outcome       `json:"evaluations"` // in the order of the request, and of the times
}

// Bundle says what is in a bundle. Of its files with tests it has only those that the rest uses.
type Bundle struct {
	Packages map[string]Policy `json:"packages"`          // by name, without data.
	Literals []string          `json:"literals"`          // the texts in the source of the policies, without the long ones
	Sources  map[string]Source `json:"sources"`           // by the path of the file, without the files with tests
	Problem  *Problem          `json:"problem,omitempty"` // it cannot be read
}

// Source is what one file with a policy says, without a look at what it uses.
type Source struct {
	Package    string   `json:"package"`
	Violations []string `json:"violations"` // the ids that stand in its rules violation, sorted
	Open       bool     `json:"open"`       // one of these rules gives an id that is put together, or none
	Risks      []string `json:"risks"`      // the violation_ids of its risk templates, sorted
	AnyRisk    bool     `json:"anyRisk"`    // one of them has none, and is for every violation, or is put together
}

// Policy is what the source says of a package. The calls are those of its rules and of all that these use, the first of each kind.
type Policy struct {
	Files  int     `json:"files"`            // that the package is in: the agent makes a piece of evidence for each
	Chance *Denied `json:"chance,omitempty"` // it gives something else each time
	Clock  *Denied `json:"clock,omitempty"`  // it looks at the real clock, so that it is right for the present time only
	Zone   *Denied `json:"zone,omitempty"`   // it can take the zone Local, when that text is anywhere
	Skip   *Denied `json:"skip,omitempty"`   // by it skip_reason can be another one at another time
	Labels *Denied `json:"labels,omitempty"` // by it the labels that the policy gives can be others at another time
}

// Denied is a call that an evaluation here cannot repeat, or not always.
type Denied struct {
	Builtin string `json:"builtin"`
	File    string `json:"file"`
	Row     int    `json:"row"`
	Why     string `json:"why"`
}

// Outcome is what a bundle gives at one time.
type Outcome struct {
	Packages []Package `json:"packages"`
	Problem  *Problem  `json:"problem,omitempty"`
}

// Package is the outcome of one policy.
type Package struct {
	Name       string            `json:"name"`
	Status     string            `json:"status"` // satisfied, not-satisfied or skipped
	Violations []string          `json:"violations"`
	Problem    string            `json:"problem"` // why the agent makes no evidence of it, such as a title that is missing
	Local      string            `json:"local"`   // the offset of the zone Local at that time, when the policy can have taken it
	Labels     map[string]string `json:"labels"`  // that the policy gives its evidence, over those of the plugin
}

// Problem is why something could not be read or evaluated.
type Problem struct {
	Code    string `json:"code"`
	Message string `json:"message"` // it can hold a value of the input
	File    string `json:"file"`
	Row     int    `json:"row"`
}

// Evaluate asks harness-policy. No package but those of the commands may run a program, so they give this.
type Evaluate func(context.Context, *Request) (*Response, error)
