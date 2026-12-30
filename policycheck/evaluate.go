package policycheck

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/compliance-framework/api/pkg/policyeval"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/bundle"
)

// patience is how long one evaluation may take.
const patience = time.Minute

// parsed is a bundle that can be evaluated.
type parsed struct {
	Bundle
	calls   *calls
	broken  *Problem // of its source, together
	modules map[string]string
	data    map[string]any
}

// Evaluate answers a request. An error is about the request itself; what is wrong with a policy is in the response.
func Evaluate(ctx context.Context, req Request) (*Response, error) {
	if req.Protocol != Protocol {
		return nil, fmt.Errorf("the request has the protocol %d, and this program speaks %d: build both programs from one version", req.Protocol, Protocol)
	}
	documents := make(map[string]any, len(req.Documents))
	for name, raw := range req.Documents {
		v, err := decode(raw)
		if err != nil {
			return nil, fmt.Errorf("the document %s is no JSON", name)
		}
		documents[name] = v
	}
	bundles := make(map[string]parsed, len(req.Bundles))
	out := &Response{Bundles: map[string]Bundle{}, Evaluations: make([][]Outcome, len(req.Evaluations))}
	for name, archive := range req.Bundles {
		bundles[name] = open(archive)
		out.Bundles[name] = bundles[name].Bundle
	}
	type job struct {
		one Evaluation
		at  time.Time
		to  *Outcome
	}
	var jobs []job
	for i, one := range req.Evaluations {
		_, known := bundles[one.Bundle]
		_, given := documents[one.Input]
		_, isObject := documents[one.Data].(map[string]any)
		if !known || !given || one.Data != "" && !isObject || len(one.Times) == 0 {
			return nil, fmt.Errorf("evaluation %d names a bundle or a document that is not there, policy data that is no object, or no time", i)
		}
		out.Evaluations[i] = make([]Outcome, len(one.Times))
		for j, at := range one.Times {
			if !time.Unix(0, at.UnixNano()).Equal(at) { // OPA counts in nanoseconds, and takes the zero time for none
				return nil, fmt.Errorf("evaluation %d has a time that a policy cannot have", i)
			}
			jobs = append(jobs, job{one, at, &out.Evaluations[i][j]})
		}
	}
	queue := make(chan job)
	var workers sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), max(len(jobs), 1)) {
		workers.Go(func() {
			for j := range queue {
				data, _ := documents[j.one.Data].(map[string]any)
				*j.to = bundles[j.one.Bundle].evaluate(ctx, documents[j.one.Input], data, j.at)
			}
		})
	}
	for _, j := range jobs {
		queue <- j
	}
	close(queue)
	workers.Wait()
	return out, ctx.Err()
}

// decode keeps every digit of a number, as the agent's evaluation does.
func decode(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("there is more after the value")
	}
	return v, nil
}

// open reads a bundle with OPA's own reader, as the agent and the API's playback do.
func open(archive []byte) parsed {
	out := parsed{Bundle: Bundle{Packages: map[string]Policy{}, Literals: []string{}, Sources: map[string]Source{}}, calls: &calls{}, modules: map[string]string{}}
	b, err := bundle.NewCustomReader(bundle.NewTarballLoader(zipped(archive))).Read()
	if err != nil {
		out.Problem = problemOf("bundle", err)
		return out
	}
	out.data = b.Data
	modules, sources, files := map[string]*ast.Module{}, map[string]string{}, []string{}
	for _, m := range b.Modules {
		name := strings.TrimPrefix(m.Path, "/")
		modules[name], sources[name] = m.Parsed, string(m.Raw)
		if !isTest(name) {
			files = append(files, name)
			out.Packages[packageName(m.Parsed)] = Policy{}
			out.Sources[name] = sourceOf(m.Parsed)
		}
	}
	if s, err := read(modules); err != nil {
		out.broken = problemOf("rego_compile_error", err)
	} else {
		out.Packages, files = s.policies(modules), append(files, s.tests(modules)...)
	}
	texts := map[string]bool{}
	for _, name := range files {
		out.modules[name] = sources[name]
		found := look(name, modules[name])
		out.calls.denied, out.calls.schemas = append(out.calls.denied, found.denied...), append(out.calls.schemas, found.schemas...)
		out.calls.remote = out.calls.remote || found.remote
		literals(modules[name], texts)
	}
	out.Literals = slices.Sorted(maps.Keys(texts))
	for _, list := range [][]Denied{out.calls.denied, out.calls.schemas} {
		slices.SortFunc(list, func(a, b Denied) int { return cmp.Or(strings.Compare(a.File, b.File), a.Row-b.Row) })
	}
	out.calls.remote = out.calls.remote || remoteRef(b.Data)
	return out
}

// problemOf takes the first of OPA's errors in the source.
func problemOf(code string, err error) *Problem {
	list, ok := errors.AsType[ast.Errors](err)
	if !ok || len(list) == 0 {
		return &Problem{Code: code, Message: err.Error()}
	}
	out := &Problem{Code: list[0].Code, Message: list[0].Message}
	if at := list[0].Location; at != nil {
		out.File, out.Row = strings.TrimPrefix(at.File, "/"), at.Row
	}
	return out
}

// zipped gives a tar as the gzipped one that OPA reads.
func zipped(archive []byte) io.Reader {
	if bytes.HasPrefix(archive, []byte{0x1f, 0x8b}) {
		return bytes.NewReader(archive)
	}
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = z.Write(archive) // a buffer takes everything
	_ = z.Close()
	return &b
}

// evaluate does as the API's playback: the sources of the modules, and the policy data over the data of the bundle.
func (p parsed) evaluate(ctx context.Context, input any, data map[string]any, at time.Time) Outcome {
	out := Outcome{Packages: []Package{}}
	if p.Problem != nil {
		out.Problem = p.Problem
		return out
	}
	denied := p.calls.denied
	if len(p.calls.schemas) > 0 && (p.calls.remote || remoteRef(input) || remoteRef(any(data))) {
		denied = append(slices.Clone(denied), p.calls.schemas...)
	}
	if len(denied) > 0 {
		d := denied[0]
		out.Problem = &Problem{Code: "sandbox", Message: "calls " + d.Builtin + ", which " + d.Why, File: d.File, Row: d.Row}
		return out
	}
	if p.broken != nil {
		out.Problem = p.broken
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	response, err := policyeval.EvaluateModules(ctx, policyeval.EvaluateModulesRequest{Modules: p.modules, Input: input, Data: policyeval.MergeData(p.data, data), EvaluatedAt: &at})
	if failed, ok := errors.AsType[*policyeval.EvalErrors](err); ok && len(failed.Errors) > 0 {
		first := failed.Errors[0]
		if first.Code == policyeval.ErrCodeNoPolicies {
			return out
		}
		out.Problem = &Problem{Code: first.Code, Message: first.Message, File: first.File, Row: first.Row}
		return out
	}
	if err != nil {
		out.Problem = &Problem{Code: "eval_error", Message: err.Error()}
		return out
	}
	_, local := slices.BinarySearch(p.Literals, localZone)
	local = local || hasText(p.data, localZone) || hasText(any(data), localZone) || hasText(input, localZone)
	for _, r := range response.Results {
		one := Package{Name: r.Package, Status: r.Status, Violations: []string{}, Problem: r.Error, Labels: r.Labels}
		for _, v := range r.Violations {
			if v.ID != nil {
				one.Violations = append(one.Violations, *v.ID)
			}
		}
		slices.Sort(one.Violations)
		if local && p.Packages[r.Package].Zone != nil {
			one.Local = at.In(time.Local).Format("UTC-07:00")
		}
		out.Packages = append(out.Packages, one)
	}
	return out
}
