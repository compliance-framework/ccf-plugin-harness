package specs

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
)

// CheckPlan checks a plan against the specifications it names. It downloads them, and reads one that is
// a path from root, the checkout that the plan is in. It needs no emulator. The error is a
// MismatchError when the plan and a specification do not agree.
func (d *Downloader) CheckPlan(ctx context.Context, plan Plan, root string) error {
	if plan.Emulator == nil {
		return fmt.Errorf("the plan of %s has no emulator, so there is nothing to check", plan.Metadata.Name)
	}
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	docs := map[string]*openAPI{}
	for _, spec := range plan.Vendor.Specs {
		var data []byte
		var err error
		if strings.HasPrefix(spec.URL, "https://") {
			err = d.notABranch(ctx, spec.URL) // spec pin would refuse it, also when nobody can tell
			if moves, ok := errors.AsType[*BranchError](err); ok {
				add("vendor.specs %s: %v", spec.ID, moves)
			} else if err != nil {
				return err
			}
			data, err = d.Get(ctx, spec.URL)
		} else {
			data, err = files.Read(os.DirFS(root), spec.URL)
		}
		if err != nil {
			return err
		}
		if sum := contract.Sum(data); sum != spec.SHA256 {
			add("vendor.specs %s: %s has the SHA-256 %s, and the plan says %s", spec.ID, contract.ShowAddress(spec.URL), sum, spec.SHA256)
		}
		if docs[spec.ID], err = document(data); err != nil {
			return fmt.Errorf("%s: %w", contract.ShowAddress(spec.URL), err)
		}
	}
	operations := map[string]contract.ManifestOperation{}
	for _, op := range plan.Emulator.Operations {
		operations[op.ID] = op
		doc := docs[op.Spec]
		found, ok := doc.operations[op.ID]
		if !ok {
			add("operation %s: is not in the specification %s", op.ID, op.Spec)
			continue
		}
		for _, status := range op.Errors {
			if op.ErrorDocs == "" && !found.declares(status) {
				add("operation %s: the specification does not list the error %d, so errorDocs has to say where it is documented", op.ID, status)
			}
		}
	}
	for _, subject := range plan.Subjects {
		for _, field := range subject.Fields {
			first, rest, _ := strings.Cut(field.Path, ".")
			if len(field.From) != 1 || first == "collection_status" || contract.IsGraphQL(field.From[0]) {
				continue // the plugin makes collection_status itself
			}
			doc := docs[operations[field.From[0]].Spec]
			op, ok := doc.operations[field.From[0]]
			if !ok {
				continue // reported above
			}
			if err := doc.answers(op, first, rest); err != nil {
				add("subject %s: %s: %v", subject.Type, field.Path, err)
			}
		}
	}
	if len(problems) > 0 {
		return &MismatchError{Problems: problems}
	}
	return nil
}

// declares tells whether the specification lists a status for the operation.
func (op operation) declares(status int) bool {
	responses := object(op.object["responses"])
	code := strconv.Itoa(status)
	return responses[code] != nil || responses[code[:1]+"XX"] != nil || responses["default"] != nil
}

// answers looks for a field of the input in what an operation answers. The first step of the path is the
// plugin's own name for the answer, or for the list of things in it.
func (d *openAPI) answers(op operation, first, rest string) error {
	schemas, err := d.success(op)
	if err != nil {
		return err
	}
	for _, schema := range schemas {
		if err := d.hasAnswer(schema, first, rest); err == nil || !errors.Is(err, errNoField) {
			return err
		}
	}
	return fmt.Errorf("the answer of %s %w", op.ID, errNoField)
}

var errNoField = errors.New("does not have it")

func (d *openAPI) hasAnswer(schema conj, first, rest string) error {
	s, err := d.expand(schema)
	if err != nil || rest == "" {
		return err
	}
	starts, err := d.itemsOf(schema)
	if err != nil {
		return err
	}
	if len(starts) == 0 {
		starts = []conj{schema}
		if strings.HasSuffix(first, "[]") { // a list inside an object, beside a count for example
			for _, name := range slices.Sorted(maps.Keys(s.fields)) {
				items, err := d.itemsOf(s.fields[name])
				if err != nil {
					return err
				}
				starts = append(starts, items...)
			}
		}
	}
	for _, start := range starts {
		if ok, err := d.has(start, strings.Split(rest, ".")); ok || err != nil {
			return err
		}
	}
	return errNoField
}

// success gives the schemas of an operation's successful JSON answer, one for each of its media types. A
// client may ask for any of them.
func (d *openAPI) success(op operation) ([]conj, error) {
	at := place{pointer: op.ID}
	responses := object(op.object["responses"])
	for _, status := range slices.Sorted(maps.Keys(responses)) {
		if !strings.HasPrefix(status, "2") {
			continue
		}
		response, p, err := d.objectAt(at.child(responses[status], "responses", status))
		if err != nil {
			return nil, err
		}
		var out []conj
		media := mediaTypes(p.child(response["content"], "content"))
		for _, name := range slices.Sorted(maps.Keys(media)) {
			if plain, _, _ := strings.Cut(name, ";"); plain == "application/json" || strings.HasSuffix(plain, "+json") {
				out = append(out, media[name])
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	return nil, fmt.Errorf("%s has no JSON answer in the specification", op.ID)
}

// CheckProjection derives the scope of an emulator's folder from the plan again. Without operations the
// two have to be equal, the pins of the specifications included. With the operations of one issue those
// have to be as the plan has them, and the plan has to have all the others; a pin that is not the plan's is
// only noted then, because moving it is another issue's work. Neither looks at the commit, which an
// amendment of the checks alone would change.
func CheckProjection(folder *contract.Folder, plan Plan, operations *[]string, note func(string)) error {
	want, err := Project(plan, folder.Scope, operations)
	if err != nil {
		return err
	}
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	have := folder.Scope
	for _, op := range want.Operations {
		if got, there := have.Operation(op.ID); !there {
			add("%s: %s of the plan is missing", contract.ScopeFile, op.ID)
		} else if !reflect.DeepEqual(got, op) {
			add("%s: %s is not as the plan has it", contract.ScopeFile, op.ID)
		}
	}
	for _, op := range have.Operations {
		if _, there := want.Operation(op.ID); !there {
			add("%s: %s is not in the plan", contract.ScopeFile, op.ID)
		}
	}
	for name, pair := range map[string][2]any{
		"auth": {have.Auth, want.Auth}, "requests": {have.Requests, want.Requests}, "faults": {have.Faults, want.Faults},
	} {
		if !reflect.DeepEqual(pair[0], pair[1]) {
			add("%s: %s is not as the plan gives it", contract.ScopeFile, name)
		}
	}
	if len(problems) == 0 && !reflect.DeepEqual(have.Operations, want.Operations) {
		add("%s: the operations are not in the plan's order", contract.ScopeFile)
	}
	for _, spec := range plan.Vendor.Specs {
		locked, there := folder.Lock.Spec(spec.ID)
		if !there {
			continue
		}
		differs := pinDiffers(locked, spec)
		vendored := spec.Vendored && contract.MayVendor(spec.Licence)
		if len(differs) == 0 && locked.Vendored != vendored { // of the plan's own pin nothing may differ, whichever issue is checked
			add("%s: %s has vendored: %v, and the plan with its licence gives %v; run harness spec pin", contract.LockFile, spec.ID, locked.Vendored, vendored)
		}
		if len(differs) == 0 {
			continue
		}
		if locked.Vendored != vendored {
			differs = append(differs, fmt.Sprintf("vendored is %v, and the plan gives %v", locked.Vendored, vendored))
		}
		if text := fmt.Sprintf("%s: %s is not pinned as the plan has it: %s", contract.LockFile, spec.ID, strings.Join(differs, "; ")); operations == nil {
			add("%s; run harness spec pin", text)
		} else {
			note(text)
		}
	}
	if len(problems) > 0 {
		slices.Sort(problems)
		return &MismatchError{Problems: problems}
	}
	return nil
}

// pinDiffers names what a pin has otherwise than the plan.
func pinDiffers(locked contract.LockedSpec, spec contract.ManifestSpec) []string {
	var out []string
	for _, v := range []struct{ what, have, want string }{
		{"version", locked.Version, spec.Version}, {"address", contract.ShowAddress(locked.Source.URL), contract.ShowAddress(spec.URL)},
		{"SHA-256", locked.Source.SHA256, spec.SHA256}, {"licence", locked.Licence.SPDX, spec.Licence},
	} {
		if v.have != v.want {
			out = append(out, fmt.Sprintf("the %s is %s, and the plan has %s", v.what, v.have, v.want))
		}
	}
	if len(out) == 0 && locked.Source.URL != spec.URL {
		out = append(out, "the query of the address is not the plan's")
	}
	return out
}

// RootOf is the checkout that a plan at plugins/<plugin>/scope.yaml is in.
func RootOf(manifest string) string {
	return filepath.Join(filepath.Dir(manifest), "..", "..")
}
