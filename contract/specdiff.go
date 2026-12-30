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
	Undecided            = "undecided" // it could not be compared, so nothing says that it is as it was
)

// What a comparison looked at in detail.
const (
	ComparedAll   = "all"
	ComparedScope = "scope"
)

// SpecDiff is what harness spec diff prints: how two versions of a specification differ in meaning.
type SpecDiff struct {
	From     SpecVersion     `json:"from" doc:"The older version"`
	To       SpecVersion     `json:"to" doc:"The newer version"`
	Compared string          `json:"compared" enum:"all|scope" doc:"all: every operation that both versions have, because there was no scope, or it has none of this specification. Whatever is not compared and differs is in notes. scope: only the operations of the scope, so nothing is said of a change in another one"`
	Changed  bool            `json:"changed" doc:"Something differs in what was compared"`
	Scoped   []SpecChange    `json:"scoped" doc:"What changed in the operations of a scope; empty when every operation was compared"`
	Unscoped []SpecChange    `json:"unscoped,omitzero" doc:"Only when every operation was compared: what changed in the operations that both versions have. A plugin may use none of them. A place in a GraphQL schema is there once, with the operation that is nearest to it"`
	Added    []SpecOperation `json:"added" doc:"Operations that only the newer version has"`
	Removed  []SpecOperation `json:"removed" doc:"Operations that only the older version has"`
	Notes    []string        `json:"notes,omitzero" doc:"What else a reader has to know: which parts are not compared and differ, and why an operation is undecided"`
}

// SpecVersion names a version by the vendor's word, or by the commit it is at, and by its content.
type SpecVersion struct {
	Version string `json:"version" doc:"As the lock or the address has it, or as the specification calls itself; empty when nothing says it"`
	SHA256  string `json:"sha256" rule:"sha256" doc:"Of the full file"`
}

// SpecChange is one change of an operation that both versions have.
type SpecChange struct {
	Op       string `json:"op" doc:"The operation"`
	Change   string `json:"change" enum:"operation-removed|param-added|param-removed|param-changed|body-changed|security-changed|status-added|status-removed|response-field-added|response-field-removed|response-field-changed|undecided" doc:"What sort of change it is. undecided: nobody can compare the operation, and notes says why"`
	At       string `json:"at" doc:"Such as query/per_page, body/name or 200/some_field, of an AWS model input/Filters/[]/Name, output/Users/[]/Arn or 404 NoSuchEntityException/message, of a GraphQL schema Type.field, and of a protobuf specification the full name of a field, as in depot.v1.Crate.name, or rest; [] is an item of a list"`
	Breaking bool   `json:"breaking" doc:"A client or an emulator of the older version can be wrong now"`
}

// SpecOperation is an operation that came or went.
type SpecOperation struct {
	ID      string `json:"id" doc:"The operation, as the scope would name it"`
	Method  string `json:"method" doc:"The HTTP method, when the specification has one"`
	Path    string `json:"path" doc:"Its path, when the specification has one"`
	Summary string `json:"summary" doc:"The vendor's own text"`
}
