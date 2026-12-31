package specs

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// CheckPlan checks a plan against the specifications it names. It downloads them, and reads one that is
// a path from d.Root, the checkout that the plan is in. It needs no emulator. The error is a
// MismatchError when the plan and a specification do not agree. note gets what a person should look at.
func (d *Downloader) CheckPlan(ctx context.Context, plan Plan, note func(string)) error {
	if plan.Emulator == nil {
		return fmt.Errorf("the plan of %s has no emulator, so there is nothing to check", plan.Metadata.Name)
	}
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	docs := map[string]source{}
	for _, spec := range plan.Vendor.Specs {
		err := d.notABranch(ctx, spec.URL) // spec pin would refuse it, also when nobody can tell
		if moves, ok := errors.AsType[*BranchError](err); ok {
			add("vendor.specs %s: %v", spec.ID, moves)
		} else if err != nil {
			return err
		}
		data, err := d.Spec(ctx, spec.URL)
		if err != nil {
			return err
		}
		if sum := contract.Sum(data); sum != spec.SHA256 {
			add("vendor.specs %s: %s has the SHA-256 %s, and the plan says %s", spec.ID, contract.ShowAddress(spec.URL), sum, spec.SHA256)
		}
		if docs[spec.ID], err = read(data); err != nil {
			return fmt.Errorf("%s: %w", contract.ShowAddress(spec.URL), err)
		}
		if format := docs[spec.ID].format(); format != spec.Format {
			add("vendor.specs %s: %s has the format %s, and the plan says %s", spec.ID, contract.ShowAddress(spec.URL), format, spec.Format)
		}
	}
	operations := map[string]contract.ManifestOperation{}
	silent := map[string]bool{}
	var refuses []string // operations of which nobody says that they answer 401
	for _, op := range plan.Emulator.Operations {
		operations[op.ID] = op
		doc := docs[op.Spec]
		if what, ok := doc.offers(op.ScopeOperation); !ok {
			if what != op.ID {
				what = op.ID + ": " + what
			}
			near := ""
			switch d := doc.(type) {
			case *openAPI:
				near = likely(d.near(op.ID))
			case *protobuf:
				near = d.near(op.ID)
			case *smithy:
				near = d.near(op.ID)
			}
			add("operation %s: is not in the specification %s%s", what, op.Spec, near)
			continue
		}
		if p, ok := doc.(interface{ fits(id string) error }); ok {
			if err := p.fits(op.ID); err != nil {
				add("operation %s: %v", op.ID, err)
				continue
			}
		}
		m, isSmithy := doc.(*smithy)
		if isSmithy {
			if odd := m.pagesOf(op.ScopeOperation); odd != "" {
				note(op.ID + ": " + odd)
			}
		}
		if d, ok := doc.(*openAPI); ok && d.saysNoBody(op.ID) {
			silent[op.ID] = true
			note(fmt.Sprintf("%s: the specification does not say what it answers with. When the vendor documents a body, describe it under answers in %s, or no answer of the emulator may have one", op.ID, contract.ConfigFile))
		}
		if !isSmithy && op.Use != contract.UseAuth && !slices.Contains(op.Errors, http.StatusUnauthorized) && !doc.declares(op.ID, http.StatusUnauthorized) {
			refuses = append(refuses, op.ID)
		}
		for _, status := range op.Errors {
			if op.ErrorDocs == "" && !doc.declares(op.ID, status) {
				add("operation %s: the specification does not list the error %d, so errorDocs has to say where it is documented", op.ID, status)
			}
		}
	}
	for _, spec := range plan.Vendor.Specs {
		g, isGraphQL := docs[spec.ID].(*graphQL)
		if !isGraphQL {
			continue
		}
		var scope []contract.ScopeOperation
		for _, op := range plan.Emulator.Operations {
			if op.Spec == spec.ID {
				scope = append(scope, op.ScopeOperation)
			}
		}
		data, err := g.index()
		if err != nil {
			return err
		}
		index, err := contract.ParseIndex(spec.ID, data)
		if err != nil {
			return err
		}
		for _, text := range Unlisted(index, scope) {
			note(text)
		}
	}
	if len(refuses) > 0 && len(plan.Vendor.Auth) > 0 { // or else there is no wrong credential
		note(fmt.Sprintf("neither the plan nor the specification has the error 401 for %s. The conformance suite tries a wrong credential, the emulator answers 401, and the run fails for a status that nobody declares: when the vendor answers so, add 401 to their errors, with errorDocs", strings.Join(refuses, ", ")))
	}
	for _, subject := range plan.Subjects {
		for _, field := range subject.Fields {
			first, rest, _ := strings.Cut(field.Path, ".")
			if len(field.From) != 1 || first == "collection_status" || contract.IsGraphQL(field.From[0]) {
				continue // the plugin makes collection_status itself
			}
			from := operations[field.From[0]]
			if m, isSmithy := docs[from.Spec].(*smithy); isSmithy && rest == "" && !slices.Contains([]string{"object", "array"}, field.Type) {
				// The input is flat, so the first step can only be a field, or something that the plugin works out.
				if _, known := m.operations[from.ID]; known && m.answers(from.ID, first) != nil {
					note(fmt.Sprintf("subject %s: %s: the answer of %s has no such field. That is right when the plugin works it out itself, and else a wrong name", subject.Type, field.Path, from.ID))
				}
				continue
			}
			if p, ok := docs[from.Spec].(interface{ answers(id, rest string) error }); ok {
				if _, known := docs[from.Spec].offers(from.ScopeOperation); !known {
					continue // reported above
				}
				if own, err := nested(rest, func(_, rest string) error { return p.answers(from.ID, rest) }); err != nil {
					add("subject %s: %s: %v", subject.Type, field.Path, err)
				} else if own != "" {
					note(ownNames(subject.Type, field.Path, from.ID, own))
				}
				continue
			}
			doc, isOpenAPI := docs[from.Spec].(*openAPI)
			if !isOpenAPI {
				continue // reported above
			}
			op, ok := doc.operations[field.From[0]]
			if !ok {
				continue // reported above
			}
			if silent[op.ID] {
				continue // harness.yaml describes it, and there is none yet
			}
			if own, err := nested(rest, func(name, rest string) error { return doc.answers(op, cmp.Or(name, first), rest) }); err != nil {
				add("subject %s: %s: %v", subject.Type, field.Path, err)
			} else if own != "" {
				note(ownNames(subject.Type, field.Path, op.ID, own))
			}
		}
	}
	if len(problems) > 0 {
		return &MismatchError{Problems: problems}
	}
	return nil
}

// nested looks for a field in an answer that a plugin can have put deeper into its input, as the workflows of a project below
// projects[]. The steps above it are the plugin's own then. look gets the name that the plugin has for the answer, or nothing for the
// first step of the path, and the path in the answer. own is the name that it was found below, and empty when that is the first step.
func nested(rest string, look func(name, rest string) error) (own string, err error) {
	if err = look("", rest); !errors.Is(err, errNoField) {
		return "", err
	}
	steps := strings.Split(rest, ".")
	for i := range len(steps) - 1 {
		again := look(steps[i], strings.Join(steps[i+1:], "."))
		if again == nil {
			return strings.Join(steps[:i+1], "."), nil
		}
		if !errors.Is(again, errNoField) {
			return "", again
		}
	}
	return "", err
}

func ownNames(subject, path, id, own string) string {
	first, _, _ := strings.Cut(path, ".")
	return fmt.Sprintf("subject %s: %s: the answer of %s has %s, and not below %s. That is right when the plugin puts the answer there itself, and else a wrong name", subject, path, id, strings.TrimPrefix(path, first+"."+own+"."), own)
}

func (d *openAPI) format() string { return contract.FormatOpenAPI }

func (d *openAPI) offers(op contract.ScopeOperation) (what string, ok bool) {
	_, ok = d.operations[op.ID]
	return op.ID, ok
}

func (d *openAPI) declares(id string, status int) bool {
	responses := object(d.operations[id].object["responses"])
	code := strconv.Itoa(status)
	return responses[code] != nil || responses[code[:1]+"XX"] != nil || responses["default"] != nil
}

// saysNoBody tells whether a GET answers well with a status that has a body as a rule, and none is declared.
func (d *openAPI) saysNoBody(id string) bool {
	op := d.operations[id]
	silent := false
	for status, v := range object(op.object["responses"]) {
		if !strings.HasPrefix(status, "2") || status == "204" || status == "205" {
			continue
		}
		response, err := d.object(v)
		if err != nil || len(object(response["content"])) > 0 {
			return false
		}
		silent = true
	}
	return silent && op.Method == http.MethodGet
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
	return fmt.Errorf("the answer of %s %w. When the vendor has it all the same, correct a copy of the specification in the repo of the plan, and name that file in the plan", op.ID, errNoField)
}

var errNoField = errors.New("does not have it")

// hasAnswer looks for a field in an answer, and then in what the vendor wraps the answer in: a plan may leave the
// wrapper out, or name it as the vendor does.
func (d *openAPI) hasAnswer(schema conj, first, rest string) error {
	s, err := d.expand(schema)
	if err != nil || rest == "" {
		return err
	}
	path := strings.Split(rest, ".")
	if ok, err := d.startsWith(schema, first, path); ok || err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(s.fields)) {
		if len(s.fields) > 1 && !wraps(name, first) {
			continue
		}
		if says, err := d.saysWhatItHolds(s.fields[name]); err != nil {
			return err
		} else if !says {
			continue
		}
		if ok, err := d.startsWith(s.fields[name], first, path); ok || err != nil {
			return err
		}
	}
	return errNoField
}

// startsWith looks for a path in a schema, or in the items of a list.
func (d *openAPI) startsWith(schema conj, first string, path []string) (bool, error) {
	starts, err := d.itemsOf(schema)
	if err != nil {
		return false, err
	}
	if len(starts) == 0 {
		starts = []conj{schema}
		if strings.HasSuffix(first, "[]") { // a list inside an object, beside a count for example
			s, err := d.expand(schema)
			if err != nil {
				return false, err
			}
			for _, name := range slices.Sorted(maps.Keys(s.fields)) {
				items, err := d.itemsOf(s.fields[name])
				if err != nil {
					return false, err
				}
				starts = append(starts, items...)
			}
		}
	}
	for _, start := range starts {
		if ok, err := d.has(start, path); ok || err != nil {
			return ok, err
		}
	}
	return false, nil
}

// wrappers are the names that vendors give to what they wrap an answer in.
var wrappers = []string{"data", "entries", "items", "records", "resource", "resources", "result", "results", "value", "values"}

// wraps tells whether a field beside others holds the answer itself: it has one of the usual names, or that of the
// thing, as one or as many. Any other field is a part of the thing, and a plan has to name it.
func wraps(field, first string) bool {
	plain := func(s string) string {
		return strings.ToLower(strings.NewReplacer("_", "", "-", "", "[]", "").Replace(s))
	}
	field, first = plain(field), plain(first)
	return slices.Contains(wrappers, field) || slices.Contains([]string{first, first + "s", first + "es", strings.TrimSuffix(first, "y") + "ies"}, field)
}

// saysWhatItHolds tells a wrapper from a value that can be anything, and from a map, whose keys are data.
func (d *openAPI) saysWhatItHolds(schema conj) (bool, error) {
	s, err := d.expand(schema)
	if err != nil {
		return false, err
	}
	if len(s.fields)+len(s.choices) > 0 || s.items != nil {
		return true, nil
	}
	return s.limits["type"] != nil && s.values == nil && !s.hasPatterns(), nil
}

// success gives the schemas of an operation's successful JSON answer, one for each of its media types. A
// client may ask for any of them.
func (d *openAPI) success(op operation) ([]conj, error) {
	at := place{pointer: op.ID}
	responses := object(op.object["responses"])
	good := slices.DeleteFunc(slices.Sorted(maps.Keys(responses)), func(status string) bool { return !strings.HasPrefix(status, "2") })
	if _, there := responses["default"]; there {
		good = append(good, "default") // beside a good answer that is JSON it is the form of the errors
	}
	for _, status := range good {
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

// projectAgain repairs a scope.json that is not as the plan has it.
const projectAgain = "harness scope project --manifest FILE --commit SHA --out " + contract.ScopeFile + ", with --operations when it has those of some issues only; then harness spec pin, when the operations or their fields are others"

// CheckProjection derives the scope of an emulator's folder from the plan again. Without operations the
// two have to be equal, the pins of the specifications included. With the operations of one issue those
// have to be as the plan has them, and the plan has to have all the others; a pin that is not the plan's is
// only noted then, because moving it is another issue's work. Neither looks at the commit, which an
// amendment of the checks alone would change.
func CheckProjection(folder *contract.Folder, plan Plan, operations *[]string, note func(string)) error {
	want, err := Project(plan, folder.Written, operations)
	if err != nil {
		return err
	}
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	have := folder.Written
	for _, op := range want.Operations {
		if got, there := have.Operation(op.ID); !there {
			add("%s: %s of the plan is missing", contract.ScopeFile, op.ID)
		} else if differs := notAsPlanned(op, got); differs != "" {
			add("%s: %s is not as the plan has it: %s", contract.ScopeFile, op.ID, differs)
		}
	}
	for _, op := range have.Operations {
		if _, there := want.Operation(op.ID); !there {
			add("%s: %s is not in the plan", contract.ScopeFile, op.ID)
		}
	}
	for name, pair := range map[string][2]string{
		"auth": {listed(want.Auth), listed(have.Auth)}, "authPending": {listed(want.AuthPending), listed(have.AuthPending)},
		"requests": {exchanges(want), exchanges(have)}, "faults": {listed(want.Faults), listed(have.Faults)},
	} {
		if pair[0] != pair[1] {
			add("%s: %s is not as the plan gives it: %s", contract.ScopeFile, name, bothWays("it", pair[0], pair[1], contract.ScopeFile))
		}
	}
	if len(problems) == 0 && !slices.EqualFunc(have.Operations, want.Operations, func(a, b contract.ScopeOperation) bool { return a.ID == b.ID }) {
		add("%s: the operations are not in the plan's order", contract.ScopeFile)
	}
	repair := ""
	if len(problems) > 0 {
		repair = "write " + contract.ScopeFile + " anew: " + projectAgain
	}
	for _, spec := range plan.Vendor.Specs {
		locked, there := folder.Lock.Spec(spec.ID)
		if !there {
			continue
		}
		differs := pinDiffers(locked, spec)
		_, mayVendor := contract.MayVendor(spec.Licence)
		vendored := spec.Vendored && mayVendor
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
		if repair != "" { // the last line
			problems = append(problems, repair)
		}
		return &MismatchError{Problems: problems}
	}
	return nil
}

// pinDiffers names what a pin has otherwise than the plan.
func pinDiffers(locked contract.LockedSpec, spec contract.ManifestSpec) []string {
	var out []string
	for _, v := range []struct{ what, have, want string }{
		{"version", locked.Version, spec.Version}, {"address", contract.ShowAddress(locked.Source.Address()), contract.ShowAddress(spec.URL)},
		{"SHA-256", locked.Source.SHA256, spec.SHA256}, {"licence", locked.Licence.SPDX, spec.Licence},
	} {
		if v.have != v.want {
			out = append(out, fmt.Sprintf("the %s is %s, and the plan has %s", v.what, v.have, v.want))
		}
	}
	if len(out) == 0 && locked.Source.Address() != spec.URL {
		out = append(out, "the query of the address is not the plan's")
	}
	return out
}

// RootOf is the checkout that a plan at plugins/<plugin>/scope.yaml is in.
func RootOf(manifest string) string {
	full, err := filepath.Abs(manifest) // or else the folders above are not known
	if err != nil {
		full = manifest
	}
	return filepath.Join(filepath.Dir(full), "..", "..")
}
