package contract

import (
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
	Params   map[string]any `json:"params" doc:"A valid request"`
	Expect   *CaseExpect    `json:"expect,omitempty" doc:"The seeded objects that the answer has to hold"`
	NotFound map[string]any `json:"notFound,omitempty" doc:"Parameters that name nothing"`
	Paginate *CasePaginate  `json:"paginate,omitempty"`
}

// CaseExpect names an object of the store by its key, or a list by its parent.
type CaseExpect struct {
	Resource string         `json:"resource" rule:"label"`
	Key      string         `json:"key,omitempty" rule:"text"`
	Parent   string         `json:"parent,omitempty" rule:"text"`
	Where    map[string]any `json:"where,omitempty" doc:"Only the objects with these values"`
}

// CasePaginate says how to fill more than one page.
type CasePaginate struct {
	PageSize int    `json:"pageSize" min:"1" max:"100"`
	Repeat   int    `json:"repeat" min:"2" max:"1000" doc:"How many objects to seed"`
	Resource string `json:"resource" rule:"label"`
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
		if g := op.Paginate; g != nil && g.Repeat <= g.PageSize {
			p.add("operations."+id+".paginate", "repeat must be more than pageSize, or there is one page only")
		}
	}
	return p
}

// ConformanceResult is conformance.json.
type ConformanceResult struct {
	Summary struct {
		Cases  int `json:"cases" min:"0"`
		Passed int `json:"passed" min:"0"`
		Failed int `json:"failed" min:"0"`
	} `json:"summary"`
	Coverage struct {
		Scoped    int `json:"scoped" min:"0"`
		Exercised int `json:"exercised" min:"0"`
		Missing   int `json:"missing" min:"0"`
	} `json:"coverage" doc:"Counts over all uses"`
	Cases []struct {
		ID       string    `json:"id"`
		Op       string    `json:"op"`
		Result   string    `json:"result" enum:"pass|fail"`
		Verdicts []Verdict `json:"verdicts"`
		Seqs     []int     `json:"seqs" doc:"The records of the transcript"`
		Reason   string    `json:"reason"`
	} `json:"cases"`
	Unmapped map[string][]string `json:"unmapped" doc:"By operation, the fields of the answer that the SDK's type lacks"`
}
