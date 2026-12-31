package contract

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/shape"
)

// Scenario is a state of the vendor's product: emulator/scenarios/baseline.yaml, or one of the two
// that a check has in its policy repo.
type Scenario struct {
	APIVersion string                  `json:"apiVersion" enum:"harness.ccf.dev/v1alpha1" doc:"The version of the format"`
	Kind       string                  `json:"kind" enum:"Scenario" doc:"What the file is"`
	Metadata   ScenarioMetadata        `json:"metadata" doc:"What the scenario is called, and what it is for"`
	Extends    string                  `json:"extends,omitempty" enum:"baseline" doc:"The scenario this one is applied on"`
	Clock      *time.Time              `json:"clock,omitempty" doc:"The time that objects are stored at, for a scenario that extends nothing"`
	Check      *ScenarioCheck          `json:"check,omitempty" doc:"What a check has to say of this state"`
	Auth       []ScenarioActor         `json:"auth,omitempty" doc:"Credentials beside the ones that may do everything"`
	TokenLife  string                  `json:"tokenLife,omitempty" rule:"duration" doc:"For the auth oauth2-client-credentials: how long a token is good, in whole seconds such as 5s, in the place of expiresIn in harness.yaml. With a short one a client that never gets another is found"`
	State      map[string][]StateEntry `json:"state,omitzero" unless:"extends" with:"faults|auth|tokenLife" keys:"label" doc:"By resource, what to change in this order. A scenario that extends another can do without it when it has faults, auth or tokenLife"`
	Faults     []Fault                 `json:"faults,omitempty" doc:"Failures that the emulator plays"`
}

// ScenarioMetadata names a scenario.
type ScenarioMetadata struct {
	Name        string `json:"name" rule:"scenario" doc:"What it is called, for a reader. --scenario and POST /_emu/reset take the name of its file"`
	Description string `json:"description" rule:"line" doc:"The state in one line, for a reader"`
}

// The values of outcome beside pass and fail, and that of agent. Only harness policy check knows them.
const (
	OutcomeSkip    = "skip"
	OutcomeNotSent = "not-sent"
	AgentFails     = "fails"
)

// ScenarioCheck is the result that a check has to have.
type ScenarioCheck struct {
	ID      string            `json:"id" rule:"label" doc:"The check, as the plan calls it"`
	Outcome string            `json:"outcome" enum:"pass|fail|skip|not-sent" doc:"What its policy has to find for the subject. For harness policy check it can be skip too, when the skip_reason of the policy has to hold, and not-sent, when the plugin may send nothing of the policy, because it could not read the data"`
	Subject map[string]string `json:"subject" keys:"label" rule:"text" doc:"The identity labels of the subject"`
	At      *time.Time        `json:"at,omitempty" doc:"The time that the policy takes for the present one. Only the policy gets it, and not the plugin. Without it the outcome is that of the evidence that was sent. It does not go with not-sent"`
	As      string            `json:"as,omitempty" rule:"label" doc:"For harness policy check: the credential of auth, by its name, that the plugin signs in with in this scenario. It stands in the place of the one that may do everything, in ${EMU_TOKEN} and the other variables with a credential"`
	Agent   string            `json:"agent,omitempty" enum:"fails" doc:"For harness policy check: the plugin has to end with an error, such as one that sends what it could read, and says at the end what it could not. What it sent is judged as in any other scenario. Without it such a run is not judged"`
}

// ScenarioActor is a credential that may do less. Its token is in creds.json under the name.
type ScenarioActor struct {
	Token       string            `json:"token" rule:"label" doc:"The name of the credential. creds.json has its value under actors"`
	Permissions map[string]string `json:"permissions" keys:"label" enum:"none|read|write|admin" doc:"By area of the vendor's product, how much it may do there. An area that is not listed is not limited. Handlers ask for it"`
}

// StateEntry changes one object, or adds some. It has exactly one of object, merge and remove.
type StateEntry struct {
	Key    string         `json:"key,omitempty" rule:"text" doc:"The object's key, with its parent's before it"`
	Parent string         `json:"parent,omitempty" rule:"text" doc:"The key of the object that a new one belongs to, for a resource with a parent"`
	Repeat int            `json:"repeat,omitempty" min:"1" max:"1000" doc:"Adds the object this many times; {{n}} counts from 1"`
	Object map[string]any `json:"object,omitempty" doc:"A whole object; it replaces one that has the key"`
	Merge  map[string]any `json:"merge,omitempty" doc:"A JSON merge patch on the object that has the key. A null takes the field away; a field that is required and null needs a whole object"`
	Remove bool           `json:"remove,omitempty" doc:"Takes the object with the key away"`
}

// Fault is a failure that the emulator plays.
type Fault struct {
	Kind       string         `json:"kind" enum:"rate-limit|secondary-rate-limit|server-error|status|latency|disconnect|query-error" doc:"query-error is for GraphQL: the status 200, errors, and no data"`
	Op         string         `json:"op" rule:"faultop" doc:"An operation's id, or * for all"`
	Where      map[string]any `json:"where,omitempty" keys:"text" of:"scalar" doc:"Only calls whose parameters have all of these values, such as { repo: app }. For REST a parameter is one of the path or the query, for GraphQL an argument, and for protobuf a field of the request. Without it every call of the operation is meant"`
	Times      int            `json:"times,omitempty" min:"0" doc:"How many calls it hits; 0 is all. With where only the calls that fit count, here and for after"`
	After      int            `json:"after,omitempty" min:"0" doc:"How many calls of its operation it leaves alone first. Every call counts, also one that another fault answers"`
	Status     int            `json:"status,omitempty" min:"400" max:"599" doc:"For server-error and status"`
	Code       string         `json:"code,omitempty" rule:"errorcode" doc:"For server-error and status: the vendor's own code of the error, such as access_denied, where one status has several. It stands for {{.Code}} in the errorEnvelope. For protobuf it is the name of a gRPC code that has this status, such as FAILED_PRECONDITION"`
	ResetIn    string         `json:"resetIn,omitempty" rule:"duration" doc:"For rate-limit"`
	RetryAfter string         `json:"retryAfter,omitempty" rule:"duration" doc:"For secondary-rate-limit"`
	Delay      string         `json:"delay,omitempty" rule:"duration" doc:"For latency. A little longer than the client's timeout is enough: the proxy goes on with a call whose client has gone, until the run ends"`
}

// FaultList is the body of PUT /_emu/faults. It takes the place of the faults before.
type FaultList struct {
	Faults []Fault `json:"faults"`
}

// PlantedFaults is the answer of GET /_emu/faults: those that the emulator has now, as they were written.
type PlantedFaults struct {
	Faults []PlantedFault `json:"faults"`
}

// PlantedFault is a fault with how many calls it hit since it was planted.
type PlantedFault struct {
	Fault
	Hits int `json:"hits" min:"0"`
}

// ParsePlantedFaults reads the answer of GET /_emu/faults.
func ParsePlantedFaults(name string, data []byte) (*PlantedFaults, error) {
	return parse[PlantedFaults](name, data)
}

func (l *FaultList) check() []Problem {
	var p problems
	for i, f := range l.Faults {
		p = append(p, f.check(indexed("faults", i))...)
	}
	return p
}

// ParseFaultList reads the body of PUT /_emu/faults.
func ParseFaultList(name string, data []byte) (*FaultList, error) {
	return parse[FaultList](name, data)
}

// ParseScenario reads a scenario.
func ParseScenario(name string, data []byte) (*Scenario, error) { return parse[Scenario](name, data) }

func (s *Scenario) check() []Problem {
	var p problems
	if s.Extends != "" && s.Clock != nil {
		p.add("clock", "belongs in the scenario that this one extends")
	}
	if s.Extends == "" && s.Clock == nil {
		p.add("clock", "is missing, and the scenario extends nothing")
	}
	if s.Extends == "" && s.Check != nil {
		p.add("check", "belongs in a scenario that extends baseline")
	}
	if s.Check != nil && len(s.Check.Subject) == 0 {
		p.add("check.subject", "names no label, so it would be every subject")
	}
	if s.Check != nil && s.Check.At != nil && !PolicyTime(*s.Check.At) {
		p.add("check.at", "is a time that a policy cannot have: it has to be from 1677-09-21T00:12:44Z to 2262-04-11T23:47:16Z")
	}
	if s.Check != nil && s.Check.At != nil && s.Check.Outcome == OutcomeNotSent {
		p.add("check.at", "does not go with the outcome not-sent: only the policy has this time, and what the plugin sends does not depend on it")
	}
	if d, err := time.ParseDuration(s.TokenLife); s.TokenLife != "" && (err != nil || d < time.Second || d%time.Second != 0) {
		p.add("tokenLife", "must be whole seconds, such as 5s")
	}
	for _, resource := range slices.Sorted(maps.Keys(s.State)) {
		for i, e := range s.State[resource] {
			at := indexed("state."+resource, i)
			forms := 0
			for _, there := range []bool{e.Object != nil, e.Merge != nil, e.Remove} {
				if there {
					forms++
				}
			}
			if forms != 1 {
				p.add(at, "must have exactly one of object, merge and remove")
			}
			if e.Object == nil && e.Key == "" {
				p.add(at, "merge and remove need a key")
			}
			if e.Object == nil && e.Parent != "" {
				p.add(at, "merge and remove find the object by its key, which has its parent's in it")
			}
			if e.Object == nil && e.Repeat != 0 {
				p.add(at, "only an object can be repeated")
			}
			p.checkFunctions(at+".object", e.Object)
			p.checkFunctions(at+".merge", e.Merge)
		}
	}
	for i, f := range s.Faults {
		p = append(p, f.check(indexed("faults", i))...)
	}
	return p
}

// checkFunctions looks for { $id: text } and { $ago: duration }. Nothing else may start with $.
func (p *problems) checkFunctions(at string, v any) {
	switch v := v.(type) {
	case []any:
		for i, e := range v {
			p.checkFunctions(indexed(at, i), e)
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			text, isText := v[k].(string)
			switch {
			case !strings.HasPrefix(k, "$"):
				p.checkFunctions(at+"."+k, v[k])
			case k != "$id" && k != "$ago":
				p.add(at+"."+k, "there are only the functions $id and $ago")
			case len(v) > 1:
				p.add(at+"."+k, "a function stands alone in its object")
			case !isText || k == "$ago" && !shape.Accepts("duration", text):
				p.add(at+"."+k, "$id takes a text, and $ago a duration such as 720h")
			}
		}
	}
}

func (f Fault) check(at string) []Problem {
	var p problems
	if f.Where != nil && len(f.Where) == 0 {
		p.add(at+".where", "names no parameter; without it the fault is for every call of the operation")
	}
	status := f.Kind == "server-error" || f.Kind == "status"
	for _, field := range []struct {
		name          string
		there, belong bool
	}{
		{"status", f.Status != 0, status},
		{"resetIn", f.ResetIn != "", f.Kind == "rate-limit"},
		{"retryAfter", f.RetryAfter != "", f.Kind == "secondary-rate-limit"},
		{"delay", f.Delay != "", f.Kind == "latency"},
	} {
		if field.there != field.belong {
			p.add(at+"."+field.name, "%s", map[bool]string{true: "is missing", false: "does not belong to " + f.Kind}[field.belong])
		}
	}
	if f.Code != "" && !status {
		p.add(at+".code", "does not belong to %s", f.Kind)
	}
	if f.Kind == "server-error" && f.Status != 0 && f.Status < 500 {
		p.add(at+".status", "must be from 500 to 599 for server-error")
	}
	return p
}
