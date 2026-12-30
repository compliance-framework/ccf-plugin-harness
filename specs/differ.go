package specs

import (
	"cmp"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Differ says what a plan has otherwise than the emulator of a folder, of all that changes what the emulator does or what a
// gate judges by: none when a client is judged alike by both. An order, the address of a page of the documentation, a licence
// and the words of a reason change neither.
func Differ(folder *contract.Folder, plan Plan) ([]string, error) {
	want, err := Project(plan, nil, nil)
	if err != nil {
		return nil, err
	}
	var out []string
	add := func(at, what, inPlan, inFolder string) {
		if inPlan != inFolder {
			out = append(out, at+": "+bothWays(what, inPlan, inFolder, "the emulator"))
		}
	}
	have := folder.Written
	for _, op := range want.Operations {
		got, there := have.Operation(op.ID)
		if !there {
			out = append(out, op.ID+" is in the plan and not in the emulator")
			continue
		}
		add(op.ID, "spec", op.Spec, got.Spec)
		add(op.ID, "use", string(op.Use), string(got.Use))
		add(op.ID, "pagination", op.Pagination, got.Pagination)
		add(op.ID, "fields", sorted(op.Fields), sorted(got.Fields))
		add(op.ID, "errors", sorted(op.Errors), sorted(got.Errors))
		if there := op.StopsEarly != ""; there != (got.StopsEarly != "") {
			out = append(out, op.ID+": "+map[bool]string{true: "stopsEarly is in the plan and not in the emulator", false: "stopsEarly is in the emulator and not in the plan"}[there])
		}
	}
	for _, op := range have.Operations {
		if _, there := want.Operation(op.ID); !there {
			out = append(out, op.ID+" is in the emulator and not in the plan")
		}
	}
	add(contract.ScopeFile, "auth", sorted(want.Auth), sorted(have.Auth))
	add(contract.ScopeFile, "authPending", sorted(want.AuthPending), sorted(have.AuthPending))
	add(contract.ScopeFile, "faults", sorted(want.Faults), sorted(have.Faults))
	if len(want.Requests.TokenExchange)+len(have.Requests.TokenExchange) > 0 && !reflect.DeepEqual(want.Requests, have.Requests) {
		add(contract.ScopeFile, "requests.tokenExchange", exchanges(want), exchanges(have))
	}
	for _, spec := range plan.Vendor.Specs {
		if locked, there := folder.Lock.Spec(spec.ID); there {
			add(contract.LockFile, "the SHA-256 of "+spec.ID, spec.SHA256, locked.Source.SHA256)
		}
	}
	return out, nil
}

func bothWays(what, inPlan, inFolder, folder string) string {
	return fmt.Sprintf("%s is %s in the plan and %s in %s", what, cmp.Or(inPlan, "none"), cmp.Or(inFolder, "none"), folder)
}

// notAsPlanned says what an operation of a scope.json has otherwise than the plan gives it, of all that is in the file.
func notAsPlanned(want, have contract.ScopeOperation) string {
	var out []string
	for _, one := range []struct{ what, inPlan, inScope string }{
		{"spec", want.Spec, have.Spec}, {"use", string(want.Use), string(have.Use)}, {"docs", want.Docs, have.Docs}, {"pagination", want.Pagination, have.Pagination},
		{"stopsEarly", quoted(want.StopsEarly), quoted(have.StopsEarly)}, {"fields", listed(want.Fields), listed(have.Fields)}, {"errors", listed(want.Errors), listed(have.Errors)},
	} {
		if one.inPlan != one.inScope {
			out = append(out, bothWays(one.what, one.inPlan, one.inScope, contract.ScopeFile))
		}
	}
	return strings.Join(out, "; ")
}

func quoted(text string) string {
	if text == "" {
		return ""
	}
	return strconv.Quote(text)
}

// listed keeps the order, which a scope.json has from its plan.
func listed[T any](list []T) string {
	var out []string
	for _, one := range list {
		out = append(out, fmt.Sprint(one))
	}
	return strings.Join(out, ", ")
}

func sorted[T cmp.Ordered](list []T) string {
	var out []string
	for _, one := range slices.Compact(slices.Sorted(slices.Values(list))) {
		out = append(out, fmt.Sprint(one))
	}
	return strings.Join(out, ", ")
}

func exchanges(s *contract.Scope) string {
	var out []string
	for kind, id := range s.Requests.TokenExchange {
		out = append(out, kind+" by "+id)
	}
	return sorted(out)
}
