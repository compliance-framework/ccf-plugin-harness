package report

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Together judges the coverage of several runs that make one: an operation that one of them exercised is exercised. A list
// that a run did not read to its end stays a failure of that run. The verdicts of each run are for Judge.
func (g *Gate) Together(dirs []string) ([]string, error) {
	var runs []*contract.CoverageReport
	for _, dir := range dirs {
		one, err := read(dir, contract.CoverageFile, contract.ParseCoverageReport)
		if err != nil {
			return nil, err
		}
		runs = append(runs, one)
	}
	var out []string
	for _, use := range g.coverage {
		for _, l := range Unexercised(use, runs) {
			if l.Fields != nil {
				out = append(out, fmt.Sprintf("coverage: %s, with use: %s: no right answer of any run had %s, which the scope lists", l.Op, use, strings.Join(l.Fields, ", ")))
			} else {
				out = append(out, fmt.Sprintf("coverage: %s, with use: %s, was exercised by no run", l.Op, use))
			}
		}
		for i, run := range runs {
			for _, o := range run.Operations {
				for _, list := range o.NextUnasked {
					if o.Use == use && o.StopsEarly == "" {
						out = append(out, fmt.Sprintf("coverage: %s, with use: %s: an answer said that there is a next page of %s, and no call of the run asked for it: %s", o.Op, use, cmp.Or(list, o.Op), dirs[i]))
					}
				}
			}
		}
	}
	return out, nil
}

// Lack is an operation that no run exercised. Fields are the scoped ones that no right answer had; nil says that there was
// no right answer.
type Lack struct {
	Op     string
	Fields []string
}

// Unexercised lists the operations of a use that runs of one scope did not exercise between them.
func Unexercised(use contract.Use, runs []*contract.CoverageReport) []Lack {
	if len(runs) == 0 {
		return nil
	}
	var out []Lack
	for _, op := range runs[0].Operations {
		if op.Use != use {
			continue
		}
		lack := Lack{Op: op.Op}
		for _, run := range runs {
			i := slices.IndexFunc(run.Operations, func(o contract.OperationCoverage) bool { return o.Op == op.Op })
			if i < 0 || run.Operations[i].OK == 0 {
				continue
			}
			if fields := run.Operations[i].FieldsMissing; lack.Fields == nil {
				lack.Fields = append([]string{}, fields...)
			} else {
				lack.Fields = slices.DeleteFunc(lack.Fields, func(f string) bool { return !slices.Contains(fields, f) })
			}
		}
		if lack.Fields == nil || len(lack.Fields) > 0 {
			out = append(out, lack)
		}
	}
	return out
}
