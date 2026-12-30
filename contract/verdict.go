package contract

import (
	"maps"
	"slices"
)

// Verdict is what the proxy says of one exchange: the first of these that holds, in this order.
type Verdict string

// The verdicts.
const (
	UnknownOperation  Verdict = "unknown-operation"  // in no pinned specification
	UnscopedOperation Verdict = "unscoped-operation" // in the specification, not in the scope
	NotImplemented    Verdict = "not-implemented"    // the emulator said that it has no handler
	RequestViolation  Verdict = "request-violation"
	ResponseViolation Verdict = "response-violation"
	OK                Verdict = "ok"
)

// The kinds of finding.
const (
	ReqParamMissing        = "req.param-missing"
	ReqParamInvalid        = "req.param-invalid"
	ReqParamUndeclared     = "req.param-undeclared"
	ReqHeaderMissing       = "req.header-missing"
	ReqContentType         = "req.content-type"
	ReqBodyInvalid         = "req.body-invalid"
	ReqBodyFieldUndeclared = "req.body-field-undeclared"
	ReqAuthShape           = "req.auth-shape"
	ReqQueryInvalid        = "req.query-invalid"
	ReqVariableInvalid     = "req.variable-invalid"

	ResStatusUndeclared = "res.status-undeclared"
	ResHeaderMissing    = "res.header-missing"
	ResContentType      = "res.content-type"
	ResBodyInvalid      = "res.body-invalid"
	ResFieldUndeclared  = "res.field-undeclared"
	ResErrorEnvelope    = "res.error-envelope"
	ResPagination       = "res.pagination"

	// These two always fail a run. They are not in the bar's file, so that no edit of it can change that.
	ReqForeignCredential = "req.foreign-credential"
	RunEscape            = "run.escape"
)

// FindingKinds lists the kinds that the bar decides on.
func FindingKinds() []string {
	return []string{
		ReqParamMissing, ReqParamInvalid, ReqParamUndeclared, ReqHeaderMissing, ReqContentType,
		ReqBodyInvalid, ReqBodyFieldUndeclared, ReqAuthShape, ReqQueryInvalid, ReqVariableInvalid,
		ResStatusUndeclared, ResHeaderMissing, ResContentType, ResBodyInvalid, ResFieldUndeclared,
		ResErrorEnvelope, ResPagination,
	}
}

// AlwaysFails tells whether a kind fails a run whatever the bar and the flags say.
func AlwaysFails(kind string) bool { return kind == ReqForeignCredential || kind == RunEscape }

// FailingVerdicts lists every verdict but ok.
func FailingVerdicts() []Verdict {
	return []Verdict{UnknownOperation, UnscopedOperation, NotImplemented, RequestViolation, ResponseViolation}
}

// The levels of a finding.
const (
	LevelFail   = "fail"
	LevelRecord = "record"
)

// Bar is the fidelity bar: which verdicts and which findings fail a run.
type Bar struct {
	APIVersion string `json:"apiVersion" enum:"harness.ccf.dev/v1alpha1" doc:"The version of the format"`
	Kind       string `json:"kind" enum:"FidelityBar" doc:"What the file is"`
	Version    int    `json:"version" min:"1" doc:"Goes up with every change of a value"`
	Verdicts   struct {
		Fail []Verdict `json:"fail" list:"nonempty unique" enum:"unknown-operation|unscoped-operation|not-implemented|request-violation|response-violation" doc:"Each of these fails a run. Only ok is not among them"`
	} `json:"verdicts" doc:"The verdicts that fail a run"`
	Findings map[string]string `json:"findings" enum:"fail|record" doc:"fail: the finding makes the exchange a violation. record: it is only listed. Every kind is here"`
}

func (b *Bar) check() []Problem {
	var p problems
	kinds := FindingKinds()
	for _, k := range kinds {
		if _, ok := b.Findings[k]; !ok {
			p.add("findings", "%s has no value", k)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(b.Findings)) {
		if !slices.Contains(kinds, k) {
			p.add("findings."+k, "is not a kind of finding that the bar decides on")
		}
	}
	return p
}

// Level is what the bar says of a finding. A kind the bar does not know fails.
func (b *Bar) Level(kind string) string {
	if level, ok := b.Findings[kind]; ok && !AlwaysFails(kind) {
		return level
	}
	return LevelFail
}
