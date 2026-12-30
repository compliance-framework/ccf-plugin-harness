package contract

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
)

// Cases is emulator/conformance/cases.yaml: what the driver needs to make its cases.
type Cases struct {
	APIVersion string                    `json:"apiVersion" enum:"harness.ccf.dev/v1alpha1"`
	Kind       string                    `json:"kind" enum:"ConformanceCases"`
	Operations map[string]OperationCases `json:"operations" keys:"operation"`
}

// OperationCases has the parameters of one operation, and what it answers with.
type OperationCases struct {
	Params   map[string]any `json:"params,omitempty" doc:"A valid request. It can be left out for an operation that needs none"`
	Expect   *CaseExpect    `json:"expect,omitempty" doc:"The seeded objects that the answer has to hold"`
	NotFound ListOrOne      `json:"notFound,omitempty" list:"nonempty single" doc:"Parameters that name nothing, or a list of such sets. One that changes a single parameter shows that the emulator looks at it"`
	// Answers is for an operation whose status is the answer, such as 204 for yes and 404 for no.
	Answers  map[string]ListOrOne `json:"answers,omitempty" keys:"status" map:"nonempty" list:"nonempty single" doc:"REST: the parameters that lead to a status, or a list of such sets, for an answer that is right without a body to compare. They are put over params"`
	Paginate *CasePaginate        `json:"paginate,omitempty"`
	// Unchecked is an explicit gap. Every parameter that is not listed here needs a case that shows its effect.
	Unchecked map[string]string `json:"unchecked,omitempty" rule:"text" doc:"Parameters of which no case shows the effect, each with the reason"`
}

// Has tells whether one of the right requests has a parameter.
func (o OperationCases) Has(param string) bool {
	_, there := o.Params[param]
	for _, list := range o.Answers {
		there = there || slices.ContainsFunc(list, func(one map[string]any) bool { _, has := one[param]; return has })
	}
	return there
}

// ListOrOne is a list of parameters, and a single set stands for a list with it.
type ListOrOne []map[string]any

// UnmarshalJSON implements json.Unmarshaler.
func (l *ListOrOne) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
		return dec.Decode((*[]map[string]any)(l))
	}
	*l = make(ListOrOne, 1)
	return dec.Decode(&(*l)[0])
}

// CaseExpect names an object of the store by its key, or a list by its parent.
type CaseExpect struct {
	Resource string         `json:"resource" rule:"label"`
	Key      string         `json:"key,omitempty" rule:"text"`
	Parent   string         `json:"parent,omitempty" rule:"text"`
	At       string         `json:"at,omitempty" rule:"pointer" doc:"Where the answer has the object or the list, as a JSON pointer such as /data, when the specification does not show it"`
	Where    map[string]any `json:"where,omitempty" doc:"Only the objects with these values. A field in an object has a path, such as attributes.status"`
	// As is for an answer that has a field under another name than the store.
	As     map[string]string `json:"as,omitempty" doc:"GraphQL: the stored name of a field that the answer has under another one, such as id: node_id for a resource with the schema of a REST API"`
	Empty  bool              `json:"empty,omitempty" doc:"The right answer has no object, such as that of a filter which nothing fits. Another case of the operation has to have objects"`
	Fields map[string]any    `json:"fields,omitempty" doc:"The values of fields beside the list, such as a count, by their name or their path. protobuf: what the messages of a stream have beside their objects, by a path such as *.time, with a value for each object by its key"`
}

// CasePaginate says how to fill more than one page.
type CasePaginate struct {
	PageSize int    `json:"pageSize" min:"1" max:"100"`
	Repeat   int    `json:"repeat" min:"2" max:"1000" doc:"How many objects to seed"`
	Resource string `json:"resource" rule:"label"`
	// OfPage is for a vendor whose count is that of the page.
	OfPage []string `json:"ofPage,omitempty" doc:"The numbers beside the list, by their paths such as meta.count, that count the objects of the page and not all of them"`
}

// ParseCases reads a cases.yaml.
func ParseCases(name string, data []byte) (*Cases, error) { return parse[Cases](name, data) }

func (c *Cases) check() []Problem {
	var p problems
	for _, id := range slices.Sorted(maps.Keys(c.Operations)) {
		op := c.Operations[id]
		if op.Expect != nil && op.Expect.Key != "" && op.Expect.Where != nil {
			p.add("operations."+id+".expect", "where belongs to a list, and a key names one object")
		}
		if op.Expect != nil && op.Expect.Empty && (op.Expect.Key != "" || op.Paginate != nil) {
			p.add("operations."+id+".expect", "an empty answer has no key, and no pages")
		}
		if g := op.Paginate; g != nil && g.Repeat <= g.PageSize {
			p.add("operations."+id+".paginate", "repeat must be more than pageSize, or there is one page only")
		}
	}
	return p
}

// ConformanceFile is the result of the driver, beside the reports of its run.
const ConformanceFile = "conformance.json"

// ConformanceResult is conformance.json.
type ConformanceResult struct {
	Emulator  ConformedEmulator   `json:"emulator" doc:"What was driven"`
	Summary   ConformanceSummary  `json:"summary"`
	Coverage  ConformanceCoverage `json:"coverage" doc:"Counts over all uses"`
	Cases     []CaseResult        `json:"cases"`
	Unchecked []UncheckedParam    `json:"unchecked" doc:"What cases.yaml says is not checked"`
	Unused    map[string][]string `json:"unused" doc:"By operation, the optional parameters that its binding never reads, and whose effect no case shows"`
	Unmapped  map[string][]string `json:"unmapped" doc:"By operation, the fields of the answer that the SDK's type lacks"`
	// Undeclared can be a mistake in the client, beside an unmapped field of the same object.
	Undeclared map[string][]string `json:"undeclared,omitempty" doc:"By operation, the fields of the SDK's type that neither the answer has nor the specification declares"`
}

// ConformedEmulator is an emulator by its contract files.
type ConformedEmulator struct {
	ScopeSHA256  string `json:"scopeSha256" rule:"sha256"`
	LockSHA256   string `json:"lockSha256" rule:"sha256"`
	ConfigSHA256 string `json:"configSha256" rule:"sha256" doc:"Of harness.yaml"`
}

// Conformed names the emulator of a folder in a ConformanceResult.
func (f *Folder) Conformed() ConformedEmulator {
	return ConformedEmulator{f.ScopeSHA256, f.LockSHA256, f.configSHA256}
}

// ConformanceSummary counts the cases.
type ConformanceSummary struct {
	Cases  int `json:"cases" min:"0"`
	Passed int `json:"passed" min:"0"`
	Failed int `json:"failed" min:"0"`
	Noted  int `json:"noted" min:"0" doc:"Those that passed and say what they did not look at"`
}

// UncheckedParam is a parameter whose effect no case shows, with the suite's reason.
type UncheckedParam struct {
	Op     string `json:"op"`
	Param  string `json:"param"`
	Reason string `json:"reason"`
}

// ConformanceCoverage counts the operations of the scope.
type ConformanceCoverage struct {
	Scoped    int `json:"scoped" min:"0"`
	Exercised int `json:"exercised" min:"0"`
	Missing   int `json:"missing" min:"0"`
}

// CaseResult is one case.
type CaseResult struct {
	ID       string    `json:"id"`
	Op       string    `json:"op"`
	Result   string    `json:"result" enum:"pass|fail"`
	Verdicts []Verdict `json:"verdicts"`
	Seqs     []int     `json:"seqs" doc:"The records of the transcript"`
	Reason   string    `json:"reason" doc:"Why it failed; for one that passed, wary and notes in one text"`
	Wary     []string  `json:"wary,omitempty" doc:"Of a case that passed: what can be a mistake, and somebody has to look at"`
	Notes    []string  `json:"notes,omitempty" doc:"Of a case that passed: what was not looked at"`
}

// ParseConformanceResult reads a conformance.json.
func ParseConformanceResult(name string, data []byte) (*ConformanceResult, error) {
	return parse[ConformanceResult](name, data)
}
