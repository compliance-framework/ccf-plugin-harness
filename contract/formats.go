package contract

import (
	"maps"
	"reflect"
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/internal/shape"
)

type format struct {
	title string
	typ   reflect.Type
}

// formats are the files that have a JSON Schema, by its name.
var formats = map[string]format{
	"bar":        {"The fidelity bar, contract/bar.yaml", reflect.TypeFor[Bar]()},
	"scope":      {"The operations an emulator has, emulator/scope.json", reflect.TypeFor[Scope]()},
	"spec-lock":  {"The pinned specifications, emulator/spec.lock", reflect.TypeFor[Lock]()},
	"spec-index": {"Every operation of a specification, emulator/spec/<id>.index.json", reflect.TypeFor[Index]()},
	"harness":    {"What the specifications leave out, emulator/harness.yaml", reflect.TypeFor[Config]()},
	"scenario":   {"A state of the vendor's product, baseline.yaml or a check's scenario", reflect.TypeFor[Scenario]()},
	"spec-diff":  {"How two versions of a specification differ, the output of harness spec diff", reflect.TypeFor[SpecDiff]()},
	"creds":      {"The credentials of one start of an emulator, creds.json", reflect.TypeFor[Creds]()},

	"transcript-record": {"One exchange, a line of transcript.ndjson", reflect.TypeFor[Record]()},
	"gap-report":        {"What the emulator or the plan lacks, gap-report.json", reflect.TypeFor[GapReport]()},
	"violations":        {"What broke the specification or the plan, violations.json", reflect.TypeFor[ViolationReport]()},
	"coverage":          {"What a run exercised of the scope, coverage.json", reflect.TypeFor[CoverageReport]()},
	"run-state":         {"Whether the reports of a run are complete, state.json", reflect.TypeFor[RunState]()},
	"run":               {"How harness run ended, run.json", reflect.TypeFor[Run]()},

	"conformance-cases": {"What the conformance driver makes its cases from, cases.yaml", reflect.TypeFor[Cases]()},
	"conformance":       {"The result of a conformance run, conformance.json", reflect.TypeFor[ConformanceResult]()},
	"plugin-e2e":        {"How an end-to-end run configures the plugin, e2e/plugin.yaml", reflect.TypeFor[PluginE2E]()},
	"expectations":      {"What the rounds of an end-to-end run have to give, expectations.json", reflect.TypeFor[[]Expectation]()},
	"policy-checks":     {"What harness policy check has to know of the plan, scenarios/checks.json of a policy repo", reflect.TypeFor[PolicyChecks]()},
	"policy-plugin":     {"Which version of the plugin a policy repo is tested with, its scenarios/plugin.yaml", reflect.TypeFor[PolicyPlugin]()},
	"policy-report":     {"What harness policy check found, policy-report.json", reflect.TypeFor[PolicyReport]()},
	"e2e-report":        {"The result of an end-to-end run, e2e-report.json", reflect.TypeFor[E2EReport]()},
}

// Schemas gives the JSON Schemas by file name, as they have to be in contract/schemas.
func Schemas() map[string][]byte {
	out := map[string][]byte{}
	for _, name := range slices.Sorted(maps.Keys(formats)) {
		f := formats[name]
		file := name + ".schema.json"
		out[file] = shape.Schema(f.typ, "https://harness.ccf.dev/schemas/v1alpha1/"+file, f.title)
	}
	return out
}
