package policyrepo

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec/smithy"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
)

// Refusals are the statuses by which a vendor says that somebody may not read something. Many say 404 for that too.
func Refusals() []int { return []int{401, 403, 404} }

// Statuses gives the statuses that each operation can fail with. A plan can have for a service of AWS what such a service sends,
// which is 400 for a refusal too, so the refusals are those that its model knows. One that several errors mean is left out: a fault
// with the status alone would not say which of them comes.
func Statuses(f *contract.Folder) (map[string][]int, error) {
	out := map[string][]int{}
	for _, op := range f.Scope.Operations {
		out[op.ID] = op.Errors
		if f.Specs[op.Spec].Format != contract.FormatSmithy {
			continue
		}
		c, err := smithy.New(f, op.Spec)
		if err != nil {
			return nil, err
		}
		all := slices.DeleteFunc(slices.Clone(op.Errors), func(status int) bool { return slices.Contains(Refusals(), status) })
		for _, status := range Refusals() {
			if _, _, err := c.Error(op.ID, status, ""); err == nil {
				all = append(all, status)
			}
		}
		slices.Sort(all)
		out[op.ID] = slices.Compact(all)
	}
	return out, nil
}

// Resource is what the baseline of an emulator has of one kind.
type Resource struct {
	Name    string
	Keys    []string
	OfModel bool // the vendor's API has such an object: its schema is one of the specification
}

// Vendor is what an author can choose from in a scenario.
type Vendor struct {
	Resources  []Resource
	Operations []string // that the plugin reads, each with the statuses of its errors
	Areas      []string // that a credential may be kept from, as far as the scenarios of the emulator have some
}

// VendorOf reads it from the emulator's folder.
func VendorOf(emulator fs.FS) (*Vendor, error) {
	f, err := contract.Open(emulator)
	if err != nil {
		return nil, err
	}
	const file = "scenarios/baseline.yaml"
	data, err := files.Read(emulator, file)
	if err != nil {
		return nil, err
	}
	baseline, err := contract.ParseScenario(file, data)
	if err != nil {
		return nil, err
	}
	statuses, err := Statuses(f)
	if err != nil {
		return nil, err
	}
	out := &Vendor{}
	for _, op := range f.Scope.Operations {
		if op.Use == contract.UseRead {
			text := op.ID
			if codes := fmt.Sprint(statuses[op.ID]); len(statuses[op.ID]) > 0 {
				text += " (" + strings.Join(strings.Fields(strings.Trim(codes, "[]")), ", ") + ")"
			}
			out.Operations = append(out.Operations, text)
		}
	}
	list, err := fs.Glob(emulator, "scenarios/*.yaml")
	if err != nil {
		return nil, err
	}
	for _, name := range list {
		data, err := files.Read(emulator, name)
		if err != nil {
			return nil, err
		}
		s, err := contract.ParseScenario(name, data)
		if err != nil {
			return nil, err
		}
		for _, a := range s.Auth {
			for area := range a.Permissions {
				if !slices.Contains(out.Areas, area) {
					out.Areas = append(out.Areas, area)
				}
			}
		}
	}
	slices.Sort(out.Areas)
	for _, r := range f.Config.Resources {
		one := Resource{Name: r.Name, OfModel: r.Schema != ""}
		for _, e := range baseline.State[r.Name] {
			if key := keyOf(r, e); key != "" {
				one.Keys = append(one.Keys, key)
			}
		}
		if len(one.Keys) > 0 {
			out.Resources = append(out.Resources, one)
		}
	}
	return out, nil
}

// keyOf is the key of an object of the baseline, of a repeated one that of the first. It is empty when the emulator makes it up.
func keyOf(r contract.Resource, e contract.StateEntry) string {
	parts := []string{}
	for _, field := range r.Key {
		switch v := e.Object[field].(type) {
		case string:
			parts = append(parts, strings.ReplaceAll(v, "{{n}}", "1"))
		case nil, map[string]any, []any:
			return ""
		default:
			parts = append(parts, fmt.Sprint(v))
		}
	}
	key := strings.Join(parts, "/")
	if e.Parent != "" && !strings.HasPrefix(key, e.Parent+"/") {
		key = e.Parent + "/" + key
	}
	return key
}

// Created is what Create did.
type Created struct {
	Files  []string // relative to the repo
	Listed []string // the ids that checks.json has now, or has other violations for
}

// Create writes the scenarios that some policies lack, and brings checks.json up to date. It changes no scenario that is there.
// subject is the type of a policy that is new in checks.json; it can be empty when the plugin has one type only.
func (r *Repo) Create(which []Policy, vendor *Vendor, subject string) (*Created, error) {
	for _, p := range which { // before anything is written
		if text := p.wrong(); text != "" {
			return nil, fmt.Errorf("%s: %s", p.File, text)
		}
	}
	out, checks := &Created{}, *r.Checks
	checks.Checks = slices.Clone(checks.Checks)
	for _, p := range which {
		i := slices.IndexFunc(checks.Checks, func(c contract.PolicyOfRepo) bool { return c.Package == p.Package })
		switch {
		case !r.Checks.ByHand():
			if i < 0 {
				return nil, fmt.Errorf("%s is not in %s, which is written from the plan: add it there, and run `harness scope project` first", p.File, contract.ChecksFile)
			}
		case i < 0:
			kind, err := r.typeOf(p, subject)
			if err != nil {
				return nil, err
			}
			checks.Checks = append(checks.Checks, contract.PolicyOfRepo{ID: p.ID, Package: p.Package, Subject: kind, Violations: p.Violations})
			out.Listed = append(out.Listed, p.ID)
		case !p.Open && !same(checks.Checks[i].Violations, p.Violations):
			checks.Checks[i].Violations = p.Violations
			out.Listed = append(out.Listed, p.ID)
		}
	}
	if len(out.Listed) > 0 {
		data, err := contract.JSON(checks)
		if err != nil {
			return nil, err
		}
		if _, err := contract.ParsePolicyChecks(contract.ChecksFile, data); err != nil { // such as a file whose name is no id
			return nil, err
		}
		if err := files.Write(r.Dir, contract.ChecksFile, data, 0o644); err != nil {
			return nil, err
		}
	}
	for _, p := range which {
		check, _ := checks.Check(p.ID)
		labels, err := r.subject(checks.SubjectType(check.Subject), vendor)
		if err != nil {
			return nil, err
		}
		for _, file := range r.missing(p) {
			if err := os.MkdirAll(filepath.Join(r.Dir, filepath.FromSlash(path.Dir(file))), 0o755); err != nil {
				return nil, err
			}
			if err := files.Write(r.Dir, file, []byte(text(path.Base(file), p.ID, labels, vendor)), 0o644); err != nil {
				return nil, err
			}
			out.Files = append(out.Files, file)
		}
	}
	return out, nil
}

// typeOf gives the subject type of a new policy.
func (r *Repo) typeOf(p Policy, wanted string) (string, error) {
	var types []string
	for _, s := range r.Checks.Subjects {
		types = append(types, s.Type)
	}
	switch {
	case slices.Contains(types, wanted):
		return wanted, nil
	case wanted == "" && len(types) == 1:
		return types[0], nil
	case wanted != "":
		return "", fmt.Errorf("the plugin has no subject type %q. It has %s", wanted, strings.Join(types, ", "))
	}
	flag := " with --subject, such as --subject "
	if strings.HasPrefix(r.HowToCreate(""), "make ") {
		flag = " with SUBJECT, such as SUBJECT="
	}
	return "", fmt.Errorf("%s: say what the policy is about%s%s. The plugin has the subject types %s", p.File, flag, types[0], strings.Join(types, ", "))
}

// subject gives the labels for check.subject: those of a scenario that is there for the type, or what the baseline has.
func (r *Repo) subject(of contract.SubjectType, vendor *Vendor) (map[string]string, error) {
	for _, p := range r.Policies {
		if check, listed := r.Checks.Check(p.ID); !listed || check.Subject != of.Type {
			continue
		}
		data, err := files.Read(os.DirFS(r.Dir), path.Join(folder, p.ID, Pass))
		if err != nil {
			continue // it can be one of those that are written now
		}
		if s, err := contract.ParseScenario(Pass, data); err == nil && s.Check != nil {
			return s.Check.Subject, nil
		}
	}
	out := map[string]string{}
	for _, label := range of.IdentityLabels {
		out[label] = Marker
		if i := slices.IndexFunc(vendor.Resources, func(r Resource) bool { return r.Name == label }); i >= 0 {
			out[label] = path.Base(vendor.Resources[i].Keys[0])
		}
	}
	return out, nil
}

var bare = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_./-]*$`)

func scalar(v string) string {
	if bare.MatchString(v) && !slices.Contains([]string{"true", "false", "null", "yes", "no", "on", "off", "y", "n"}, strings.ToLower(v)) {
		return v
	}
	return fmt.Sprintf("%q", v)
}

// text is a new scenario.
func text(name, id string, labels map[string]string, vendor *Vendor) string {
	var b strings.Builder
	kind := strings.TrimSuffix(name, ".yaml")
	what := map[string]string{Pass: "what makes the policy pass, in one line", Fail: "what is wrong here, in one line", Unreadable: "what cannot be read, in one line"}[name]
	fmt.Fprintf(&b, "apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata:\n  name: %s-%s\n  description: %s %s\nextends: baseline\n", id, kind, Marker, what)
	outcome := "pass"
	switch name {
	case Pass:
		b.WriteString("# What is different from the plugin's baseline. Most policies pass on the baseline as it is, and need nothing here.\nstate: {}\n")
	case Fail:
		outcome = "fail"
		b.WriteString("# What is different from the plugin's baseline: what the policy has to find. The baseline has these objects, and\n# emulator/scenarios/baseline.yaml of the plugin has their fields:\n")
		for _, r := range vendor.Resources {
			keys := r.Keys
			more := ""
			if len(keys) > 4 {
				keys, more = keys[:4], fmt.Sprintf(" and %d more", len(keys)-4)
			}
			fmt.Fprintf(&b, "#   %s: %s%s\n", r.Name, strings.Join(keys, ", "), more)
		}
		b.WriteString("# merge changes fields of one, remove: true takes one away, and object adds one.\nstate:\n")
		resource, key := Marker, Marker
		if len(vendor.Resources) > 0 { // a region of AWS has nothing to change
			r := vendor.Resources[max(0, slices.IndexFunc(vendor.Resources, func(r Resource) bool { return r.OfModel }))]
			resource, key = r.Name, r.Keys[0]
		}
		fmt.Fprintf(&b, "  %s:\n    - key: %s\n      merge:\n        %s: a field of the vendor's API, and a value on which the policy fails\n", resource, scalar(key), Marker)
	case Unreadable:
		outcome = "skip"
		fmt.Fprintf(&b, "# The call that brings the data of the policy fails. The policy may then not pass. These are the calls of\n# the plugin, with the statuses that each can fail with. The policy is tried with the others of 401, 403 and 404 too.\n#   %s\nfaults:\n  - { kind: status, op: %s, status: 403 }\n", strings.Join(vendor.Operations, "\n#   "), Marker)
		if len(vendor.Areas) > 0 {
			fmt.Fprintf(&b, "# Some vendors give an answer without the fields that a credential may not see. To play that, write this in the place of\n# faults, and as: limited under check. The areas are %s.\n# auth:\n#   - { token: limited, permissions: { %s: none } }\n", strings.Join(vendor.Areas, ", "), vendor.Areas[0])
		}
	}
	fmt.Fprintf(&b, "check:\n  id: %s\n", id)
	if name == Unreadable {
		b.WriteString("  # skip: the skip_reason of the policy holds. not-sent: the plugin sends nothing of the policy after this failure.\n  # fail: the policy is meant to fail when nobody knows. Add agent: fails below when the plugin ends with an error.\n")
	}
	fmt.Fprintf(&b, "  outcome: %s\n  subject:\n", outcome)
	for _, label := range slices.Sorted(maps.Keys(labels)) {
		fmt.Fprintf(&b, "    %s: %s\n", label, scalar(labels[label]))
	}
	return b.String()
}
