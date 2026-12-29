package contract

// The changes that harness spec diff tells apart.
const (
	OperationRemoved     = "operation-removed" // also one that has another method or path now
	ParamAdded           = "param-added"
	ParamRemoved         = "param-removed"
	ParamChanged         = "param-changed"
	BodyChanged          = "body-changed"
	SecurityChanged      = "security-changed" // it asks for another credential
	StatusAdded          = "status-added"
	StatusRemoved        = "status-removed"
	ResponseFieldAdded   = "response-field-added"
	ResponseFieldRemoved = "response-field-removed"
	ResponseFieldChanged = "response-field-changed"
)

// SpecDiff is what harness spec diff prints: how two versions of a specification differ in meaning.
type SpecDiff struct {
	From    SpecVersion     `json:"from"`
	To      SpecVersion     `json:"to"`
	Changed bool            `json:"changed"`
	Scoped  []SpecChange    `json:"scoped" doc:"What changed in the operations of a scope; empty when none was given"`
	Added   []SpecOperation `json:"added" doc:"Operations that only the newer version has"`
	Removed []SpecOperation `json:"removed"`
}

// SpecVersion names a version by the vendor's word, or by the commit it is at, and by its content.
type SpecVersion struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256" rule:"sha256"`
}

// SpecChange is one change of a scoped operation.
type SpecChange struct {
	Op       string `json:"op"`
	Change   string `json:"change" enum:"operation-removed|param-added|param-removed|param-changed|body-changed|security-changed|status-added|status-removed|response-field-added|response-field-removed|response-field-changed"`
	At       string `json:"at" doc:"Such as query/per_page, body/name or 200/some_field; [] is an item of a list"`
	Breaking bool   `json:"breaking" doc:"A client or an emulator of the older version can be wrong now"`
}

// SpecOperation is an operation that came or went.
type SpecOperation struct {
	ID      string `json:"id"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Summary string `json:"summary" doc:"The vendor's own text"`
}
