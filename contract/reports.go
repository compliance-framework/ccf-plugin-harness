package contract

import (
	"path/filepath"
	"strings"
	"time"
)

// The files of a run's --out folder.
const (
	TranscriptFile = "transcript.ndjson"
	GapReportFile  = "gap-report.json"
	ViolationsFile = "violations.json"
	CoverageFile   = "coverage.json"
	RunFile        = "run.json"
	StateFile      = "state.json"
)

// Record is one exchange: a line of transcript.ndjson.
type Record struct {
	Seq        int               `json:"seq" min:"1"`
	Time       time.Time         `json:"time"`
	DurationMs int64             `json:"durationMs" min:"0"`
	Mode       string            `json:"mode" enum:"endpoint|forward"`
	Case       string            `json:"case" doc:"The conformance case that made the request"`
	Spec       string            `json:"spec" doc:"Empty when no specification answers for the address"`
	Op         string            `json:"op" doc:"Empty when the operation is unknown"`
	Fields     []string          `json:"fields" doc:"GraphQL fields that are not in the scope"`
	Verdict    Verdict           `json:"verdict" enum:"unknown-operation|unscoped-operation|not-implemented|request-violation|response-violation|ok|" doc:"Empty when error is set: such an exchange was not judged"`
	Request    RecordedRequest   `json:"request"`
	Response   *RecordedResponse `json:"response" doc:"null when there was none"`
	Findings   []Finding         `json:"findings"`
	Gap        *Gap              `json:"gap" doc:"What the emulator said it does not have"`
	GoodFor    int               `json:"goodFor,omitempty" min:"1" doc:"Of an answer with a token: the seconds until it expires, as expires_in says"`
	Error      string            `json:"error" doc:"Why the exchange could not be judged, such as emulator-unreachable"`
	Failed     string            `json:"failed,omitempty" doc:"With the error emulator-failed: what the emulator says of it, and the line of its code, such as panic at handlers/teams.go:42, and behind message the field that a message cannot hold"`
}

// EmulatorFailed is the error of an exchange in which the emulator said that it is broken.
const EmulatorFailed = "emulator-failed"

// ClientGone is the error of an exchange whose client gave up, and to which the emulator had no answer yet
// when the run ended. It has no verdict and covers no operation. It is no reason not to judge the run: that a
// client does not wait for ever is right. What was wrong with its request counts as ever.
const ClientGone = "client-gone"

// DisconnectPlanned is the error of an exchange that the emulator was told to cut. It has no verdict and
// covers no operation, but it is no reason not to judge the run, as every other error is.
const DisconnectPlanned = "disconnect-planned"

// RecordedRequest is a request by its names. What it holds is in Values.
type RecordedRequest struct {
	Method      string          `json:"method"`
	Host        string          `json:"host" doc:"The vendor's host"`
	Path        string          `json:"path" doc:"Of the operation, as the specification writes it, such as /orgs/{org}. As it was sent when the operation is unknown, but for what has the shape of a credential"`
	Query       []string        `json:"query" doc:"The names of its parameters"`
	Headers     []string        `json:"headers" doc:"The names of its headers"`
	Fields      []string        `json:"fields" doc:"The fields of the body that the specification declares, as JSON pointers without the numbers of items"`
	OtherFields int             `json:"otherFields" min:"0" doc:"How many fields it has that the specification does not declare: their names can be data"`
	Auth        RecordedAuth    `json:"auth"`
	Values      *RecordedValues `json:"values,omitempty" doc:"Only at the log level debug"`
}

// RecordedValues is what a request or an answer holds. A run writes it at the log level debug, and such a report is not
// for sharing. What is a credential for certain is left out here too: Authorization, cookies, API keys, what a token
// address gets and gives, everything that the emulator minted, and what has the shape of a well-known vendor's token.
type RecordedValues struct {
	Path      string              `json:"path,omitempty" doc:"As it was sent"`
	Query     map[string][]string `json:"query,omitempty"`
	Headers   map[string][]string `json:"headers"`
	Body      any                 `json:"body" doc:"null when there is none; a text when it is no JSON, or when truncated"`
	Truncated bool                `json:"truncated"`
}

// RecordedAuth says how a request presented its credential.
type RecordedAuth struct {
	Kind       string `json:"kind" doc:"As in the scope, such as pat or basic; empty when it is none of the emulator's credentials"`
	Scheme     string `json:"scheme" doc:"In lower case; empty when there is no Authorization header, other when it is none that is known"`
	WellFormed bool   `json:"wellFormed"`
}

// RecordedResponse is the emulator's answer, by its names too.
type RecordedResponse struct {
	Status      int             `json:"status"`
	Fault       bool            `json:"fault" doc:"The emulator says that it was told to answer so"`
	Errors      int             `json:"errors,omitempty" min:"1" doc:"GraphQL: how many errors an answer with the status 200 has"`
	Headers     []string        `json:"headers"`
	Fields      []string        `json:"fields"`
	OtherFields int             `json:"otherFields" min:"0"`
	Values      *RecordedValues `json:"values,omitempty" doc:"Only at the log level debug"`
}

// Finding is one thing in an exchange that breaks the specification or the plan.
type Finding struct {
	Kind  string `json:"kind"`
	Level string `json:"level" enum:"fail|record"`
	At    string `json:"at" doc:"Where: a JSON pointer in the body, with * for a name that the specification does not declare unless the log level is debug, or query/<name>, path/<name>, header/<name>, status"`
	Rule  string `json:"rule" doc:"What it breaks. It never holds the value"`
}

// Gap is the emulator's word that it has no handler.
type Gap struct {
	Op     string   `json:"op"`
	Fields []string `json:"fields"`
}

// GapReport is gap-report.json: what the emulator or the plan lacks.
type GapReport struct {
	Gaps []GapEntry `json:"gaps" doc:"One for each verdict, operation and set of fields"`
}

// GapEntry is one gap with a sample.
type GapEntry struct {
	Verdict   Verdict   `json:"verdict" enum:"unknown-operation|unscoped-operation|not-implemented"`
	Spec      string    `json:"spec"`
	Op        string    `json:"op"`
	Fields    []string  `json:"fields"`
	Count     int       `json:"count" min:"1"`
	SampleSeq int       `json:"sampleSeq" min:"0" doc:"The seq of the sample's record; 0 for a call to a host that is not mapped, which has none"`
	Sample    GapSample `json:"sample"`
	Hint      string    `json:"hint,omitempty" doc:"What the call is likely to be, such as an operation without the basePath of harness.yaml"`
}

// GapSample is the first request of a gap.
type GapSample struct {
	Method string   `json:"method"`
	Host   string   `json:"host"`
	Path   string   `json:"path" doc:"As in a record of the transcript"`
	Query  []string `json:"query" doc:"The names of its parameters"`
}

// ViolationReport is violations.json.
type ViolationReport struct {
	Violations []Violation `json:"violations" doc:"The findings that the bar fails"`
	Recorded   []Violation `json:"recorded" doc:"The findings that the bar only records"`
	Escapes    []Escape    `json:"escapes" doc:"Connections that missed the configured endpoint"`
	Bar        int         `json:"bar" doc:"The version of the fidelity bar"`
	FailOn     string      `json:"failOn" doc:"The gate of the run: bar, none, or a list of verdicts and kinds"`
}

// Violation counts one finding.
type Violation struct {
	Verdict   Verdict `json:"verdict" enum:"request-violation|response-violation"`
	Spec      string  `json:"spec"`
	Op        string  `json:"op"`
	Kind      string  `json:"kind"`
	At        string  `json:"at"`
	Rule      string  `json:"rule"`
	Count     int     `json:"count" min:"1"`
	SampleSeq int     `json:"sampleSeq" min:"1"`
}

// Escape counts the connections to one host that missed the configured endpoint.
type Escape struct {
	Host      string    `json:"host"`
	Count     int       `json:"count" min:"1"`
	FirstTime time.Time `json:"firstTime"`
	Hint      string    `json:"hint,omitempty" doc:"What the calls can be, such as those for a token whose address is not that of harness.yaml"`
}

// CoverageReport is coverage.json.
type CoverageReport struct {
	Read       UseCoverage         `json:"read"`
	Auth       UseCoverage         `json:"auth"`
	Seed       UseCoverage         `json:"seed"`
	Operations []OperationCoverage `json:"operations"`
	NeverHit   []Fault             `json:"neverHit,omitempty" doc:"The faults of the scenario that hit no call, when the emulator could be asked at the end of the run"`
}

// Of gives the coverage of one use.
func (c *CoverageReport) Of(use Use) *UseCoverage {
	switch use {
	case UseAuth:
		return &c.Auth
	case UseSeed:
		return &c.Seed
	}
	return &c.Read
}

// UseCoverage says how much of the scope was exercised, for one use.
type UseCoverage struct {
	Scoped    int      `json:"scoped" min:"0"`
	Exercised int      `json:"exercised" min:"0" doc:"Operations with at least one exchange that ended ok and below 400, and with every scoped field in an answer"`
	Missing   []string `json:"missing" doc:"The others"`
}

// OperationCoverage is what a run did with one scoped operation.
type OperationCoverage struct {
	Op            string   `json:"op"`
	Use           Use      `json:"use" enum:"read|auth|seed"`
	OK            int      `json:"ok" min:"0" doc:"Exchanges with the verdict ok and a status below 400, and for GraphQL with an answer that is neither null nor beside errors; only these exercise the operation"`
	Other         int      `json:"other" min:"0" doc:"All others that were judged, so also a declared error"`
	PagesFollowed int      `json:"pagesFollowed" min:"0" doc:"Requests that ended ok and asked for a page after the first"`
	NextUnasked   []string `json:"nextUnasked,omitempty" list:"unique" doc:"The lists of which a right answer said that there is a next page, while no call of the run asked for one: of GraphQL the connections, as Type.field, and otherwise the operation itself. Never of one with pagination: none, nor in the run of a conformance suite"`
	NextUntold    bool     `json:"nextUntold,omitempty" doc:"The operation has pages, no right answer said whether there is a next one where the harness looks, and no call of the run asked for one"`
	Statuses      []int    `json:"statuses"`
	FieldsMissing []string `json:"fieldsMissing" doc:"GraphQL: scoped fields that no right answer had. A null is none"`
	Unanswered    []string `json:"unanswered,omitempty" doc:"Fields that the specification declares and that no answer had; with a * at its end, a list or an object that nothing was ever in"`
	Untold        bool     `json:"untold,omitempty" doc:"The specification declares no field of its answers, so nothing tells what was missing in them"`
	Read          []string `json:"read,omitempty" doc:"Those of them, and of defaults, that the plan's policies read, when the run had the plan"`
	Defaults      []string `json:"defaults,omitempty" list:"unique" doc:"protobuf: fields that had their default value in every answer, where the wire does not tell a value from a field that the emulator forgot"`
	Unsure        []string `json:"unsure,omitempty" list:"unique" doc:"protobuf: fields that a request has to have, and that one was sent without or with a value that is 0 or false, which look the same on the wire"`
}

// RunState is state.json: whether the reports of a run are complete. A run that was killed, or whose
// proxy never served, leaves it incomplete, and is not judged as a clean one.
type RunState struct {
	Complete  bool `json:"complete" doc:"The proxy has ended and accounted for every connection"`
	Exchanges int  `json:"exchanges" min:"0" doc:"The lines of transcript.ndjson, when the run is complete"`
	Escapes   int  `json:"escapes" min:"0" doc:"The connections that missed the endpoint, when the run is complete"`
}

// ParseRunState reads state.json.
func ParseRunState(name string, data []byte) (*RunState, error) { return parse[RunState](name, data) }

// Run is run.json: how a harness run ended.
type Run struct {
	Command  string    `json:"command" doc:"The program's name, without its arguments"`
	ExitCode int       `json:"exitCode" doc:"The command's own"`
	Gate     string    `json:"gate" enum:"passed|failed|not-judged"`
	Reasons  []string  `json:"reasons" doc:"Why the gate did not pass"`
	FailOn   string    `json:"failOn"`
	Coverage string    `json:"coverage" enum:"read|all|none" doc:"Which operations of the scope had to be exercised, with every list read to its end"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
}

// ParseRun reads a run.json.
func ParseRun(name string, data []byte) (*Run, error) { return parse[Run](name, data) }

// Creds is creds.json: the credentials the kit made for one start of an emulator. They are valid
// nowhere else.
type Creds struct {
	Token  string            `json:"token" rule:"minted"`
	Bearer string            `json:"bearer" rule:"minted"`
	App    CredsApp          `json:"app"`
	Basic  *CredsBasic       `json:"basic,omitempty" doc:"For the auth basic"`
	OAuth2 *CredsOAuth2      `json:"oauth2,omitempty" doc:"For the auth oauth2-client-credentials"`
	JWT    *CredsJWT         `json:"jwtBearer,omitempty" doc:"For the auth jwt-bearer"`
	Keys   map[string]string `json:"keys,omitempty" keys:"header" rule:"minted" doc:"For the auth api-key: the key of each header"`
	Params map[string]string `json:"params,omitempty" keys:"text" rule:"minted" doc:"For the auth api-key: the key of each parameter in the query"`
	Actors map[string]string `json:"actors,omitempty" keys:"label" rule:"minted" doc:"The tokens of a scenario's actors, by name. One can stand in the place of the password or of a key"`
	// Instance tells one start of an emulator from another. It is no credential.
	Instance string `json:"instance,omitempty" rule:"text" doc:"The start of the emulator that made these: /_emu/info has the same"`
}

// Key gives the key for a place, as SignIn.Keys names it.
func (c *Creds) Key(name string) string {
	if param, ok := KeyParam(name); ok {
		return c.Params[param]
	}
	return c.Keys[name]
}

// CredsBasic is a user with a password. One of the two can be the key of a vendor that has no such thing.
type CredsBasic struct {
	User     string `json:"user" rule:"text"`
	Password string `json:"password"`
}

// CredsOAuth2 is what a client gets its token with.
type CredsOAuth2 struct {
	ClientID     string `json:"clientId" rule:"minted"`
	ClientSecret string `json:"clientSecret" rule:"minted"`
}

// CredsApp is a GitHub App.
type CredsApp struct {
	ID             int64  `json:"id" min:"1"`
	InstallationID int64  `json:"installationId" min:"1"`
	KeyFile        string `json:"keyFile" doc:"The private key, beside creds.json"`
}

func (c *Creds) check() []Problem {
	var p problems
	if !besideCreds(c.App.KeyFile) {
		p.add("app.keyFile", "must be the name of a file beside creds.json")
	}
	if c.Basic != nil && !strings.HasPrefix(c.Basic.User, TokenPrefix) {
		p.add("basic.user", "must start with %s", TokenPrefix)
	}
	c.JWT.check(&p)
	return p
}

// besideCreds tells whether a name can be that of a file beside creds.json.
func besideCreds(name string) bool { return name != "" && name == filepath.Base(name) && name != ".." }

// TokenPrefix starts every token that the kit mints or issues.
const TokenPrefix = "emu_"

// ParseCreds reads a creds.json.
func ParseCreds(name string, data []byte) (*Creds, error) { return parse[Creds](name, data) }

// ParseGapReport reads a gap-report.json.
func ParseGapReport(name string, data []byte) (*GapReport, error) {
	return parse[GapReport](name, data)
}

// ParseViolationReport reads a violations.json.
func ParseViolationReport(name string, data []byte) (*ViolationReport, error) {
	return parse[ViolationReport](name, data)
}

// ParseCoverageReport reads a coverage.json.
func ParseCoverageReport(name string, data []byte) (*CoverageReport, error) {
	return parse[CoverageReport](name, data)
}

// ParseRecord reads one line of a transcript.ndjson.
func ParseRecord(name string, data []byte) (*Record, error) { return parse[Record](name, data) }
