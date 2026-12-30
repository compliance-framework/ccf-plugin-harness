package specs

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/httprule"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// protobuf is a set of .proto files that was read.
type protobuf struct {
	*protospec.Spec
	files    []protospec.File           // the root first
	patterns func() map[string][]string // the forms that the names of each type of resource can have, sorted, read once
}

func parseProtobuf(data []byte) (*protobuf, error) {
	files, err := protospec.Split(data)
	if err != nil {
		return nil, err
	}
	read, err := protospec.Compile(files)
	if err != nil {
		return nil, fmt.Errorf("the .proto files cannot be read: %w", err)
	}
	return &protobuf{read, files, sync.OnceValue(func() map[string][]string { return formsOf(read) })}, nil
}

var pathVariable = regexp.MustCompile(`\{[^}=]*(=\*\*)?[^}]*\}`)

// formsOf leaves the names of the variables out of the patterns of resources: they say nothing of the names that fit.
func formsOf(s *protospec.Spec) map[string][]string {
	out := s.Patterns()
	for kind, patterns := range out {
		for i, one := range patterns {
			patterns[i] = pathVariable.ReplaceAllString(one, "{$1}")
		}
		slices.Sort(patterns)
		out[kind] = slices.Compact(patterns)
	}
	return out
}

func (p *protobuf) format() string { return contract.FormatProtobuf }

func (p *protobuf) subset(scope []contract.ScopeOperation) ([]byte, error) {
	var ids []string
	for _, op := range scope {
		if what, ok := p.offers(op); !ok {
			return nil, &UnknownOperationError{ID: what}
		}
		if err := p.fits(op.ID); err != nil {
			return nil, fmt.Errorf("%s: %w", op.ID, err)
		}
		ids = append(ids, op.ID)
	}
	files, err := p.Cut(p.files, ids)
	if err != nil {
		return nil, err
	}
	return protospec.Join(files)
}

// derive has no use for an envelope: the errors of gRPC have one form, whoever sends them.
func (p *protobuf) derive(scope []contract.ScopeOperation, _ string) (*Derived, error) {
	out := &Derived{Format: contract.FormatProtobuf, Transforms: []string{}, UncheckedPatterns: []string{}}
	err := p.apart(scope)
	if err != nil {
		return nil, err
	}
	if out.Subset, err = p.subset(scope); err != nil {
		return nil, err
	}
	if out.Index, err = contract.JSON(contract.Index{Format: contract.FormatProtobuf, Operations: p.Operations()}); err != nil {
		return nil, err
	}
	if _, err := protospec.Open(out.Subset); err != nil {
		return nil, fmt.Errorf("the subset cannot be read by itself: %w", err)
	}
	return out, nil
}

// apart refuses a REST call of the scope whose path another one can have too, when neither is the more specific one: nobody
// could say which of the two methods a client meant.
func (p *protobuf) apart(scope []contract.ScopeOperation) error {
	type call struct {
		op string
		contract.RESTForm
		template *httprule.Template
		scoped   bool
	}
	var all []call
	for _, op := range p.Operations() {
		scoped := slices.ContainsFunc(scope, func(s contract.ScopeOperation) bool { return s.ID == op.ID })
		for _, form := range op.REST {
			template, err := httprule.Parse(form.Path)
			if err != nil {
				return fmt.Errorf("%s: the REST path %s %w", op.ID, form.Path, err)
			}
			for _, o := range all {
				if o.op != op.ID && o.Method == form.Method && (o.scoped || scoped) && o.template.Overlaps(template) && o.template.Within(template) == template.Within(o.template) {
					return fmt.Errorf("%s and %s have REST calls that one path fits, %s %s and %s, and nothing tells which is meant", o.op, op.ID, form.Method, o.Path, form.Path)
				}
			}
			all = append(all, call{op.ID, form, template, scoped})
		}
	}
	return nil
}

func (p *protobuf) offers(op contract.ScopeOperation) (what string, ok bool) {
	return op.ID, p.Method(op.ID) != nil
}

// near helps with an id that is not there. When a single method can be meant by a short name, or by one with a dot for the
// slash, it gives the whole id, and when there is no such service it gives those that there are.
func (p *protobuf) near(id string) string {
	dotted := func(id string) string { return "." + strings.ReplaceAll(id, "/", ".") }
	wanted := dotted(id)
	service := wanted[:strings.LastIndexByte(wanted, '.')]
	var ids, services []string
	known := false
	for _, op := range p.Operations() {
		if strings.HasSuffix(dotted(op.ID), wanted) {
			ids = append(ids, op.ID)
		}
		of, _, _ := strings.Cut(op.ID, "/")
		known = known || service != "" && strings.HasSuffix("."+of, service)
		if !slices.Contains(services, of) {
			services = append(services, of)
		}
	}
	switch {
	case len(ids) == 1:
		return ". Its id is " + ids[0]
	case known:
		return ""
	case len(services) == 0:
		return ". " + p.Root.Path() + " has no service"
	}
	return ". The services of " + p.Root.Path() + " are " + strings.Join(services, ", ")
}

// fits tells why the harness cannot play a method that the specification has.
func (p *protobuf) fits(id string) error {
	m := p.Method(id)
	if m.IsStreamingClient() {
		return errors.New("takes a stream of requests, which the harness does not support: it has single calls and streams of answers")
	}
	seen := map[protoreflect.FullName]bool{}
	var check func(d protoreflect.MessageDescriptor) error
	check = func(d protoreflect.MessageDescriptor) error {
		if seen[d.FullName()] || protospec.InLibrary(d.ParentFile().Path()) {
			return nil
		}
		seen[d.FullName()] = true
		if d.ExtensionRanges().Len() > 0 {
			return fmt.Errorf("%s can have extensions, which the harness does not support", d.FullName())
		}
		for i := range d.Fields().Len() {
			f := d.Fields().Get(i)
			if f.Kind() == protoreflect.GroupKind {
				return fmt.Errorf("%s is a group, which the harness does not support", f.FullName())
			}
			if f.Message() != nil {
				if err := check(f.Message()); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return cmp.Or(check(m.Input()), check(m.Output()))
}

// unlicensed says which files of a subset have no word of a licence; empty when all of them have one.
func unlicensed(spec contract.LockedSpec, subset []byte) string {
	files, err := protospec.Split(subset)
	if err != nil {
		return ""
	}
	var names []string
	for _, f := range files {
		if !protospec.NamesALicence(f.Text) {
			names = append(names, f.Path)
		}
	}
	says, them := "say", "them"
	switch n := len(names); n {
	case 0:
		return ""
	case 1:
		says, them = "says", "it"
	default:
		names = append(names[:n-2], names[n-2]+" and "+names[n-1])
	}
	return fmt.Sprintf("%s: %s %s nothing of a copyright or a licence, and the subset in the repo has a copy of %s: see that %s holds for %s too", spec.ID, strings.Join(names, ", "), says, them, spec.Licence.SPDX, them)
}

// declares is false: a .proto file says nothing of the errors of a method.
func (p *protobuf) declares(string, int) bool { return false }

// madeFor takes the scope out of the subset, which has to give the subset again.
func (p *protobuf) madeFor(scope []contract.ScopeOperation, spec *contract.Spec) error {
	again, err := p.subset(scope)
	if err != nil {
		return mismatch("%s: does not have what the scope needs: %v; run harness spec pin", spec.Subset.Path, err)
	}
	if !bytes.Equal(again, spec.SubsetData) {
		return mismatch("%s: was not made for the scope as it is now; run harness spec pin", spec.Subset.Path)
	}
	return nil
}

// version is the name of the package, such as google.cloud.asset.v1, when nobody gave one.
func (p *protobuf) version(name string) string { return cmp.Or(name, string(p.Root.Package())) }

func (p *protobuf) list() map[string]contract.SpecOperation {
	out := map[string]contract.SpecOperation{}
	for _, op := range p.Operations() {
		out[op.ID] = contract.SpecOperation{ID: op.ID, Method: op.Method, Path: op.Path, Summary: p.summary(op.ID)}
	}
	return out
}

// summary is what the vendor wrote before a method.
func (p *protobuf) summary(id string) string {
	return strings.TrimSpace(p.Root.SourceLocations().ByDescriptor(p.Method(id)).LeadingComments)
}

// answers looks for a field of the input in what a method answers. The first step of the path is the plugin's own name for
// the answer, or for the list of things in it. A plugin writes a field by either of its names.
func (p *protobuf) answers(id, rest string) error {
	if rest == "" {
		return nil
	}
	out := p.Method(id).Output()
	starts := []protoreflect.MessageDescriptor{out}
	for i := range out.Fields().Len() {
		if f := out.Fields().Get(i); f.IsList() && f.Message() != nil {
			starts = append(starts, f.Message())
		}
	}
	if slices.ContainsFunc(starts, func(d protoreflect.MessageDescriptor) bool { return hasField(d, strings.Split(rest, ".")) }) {
		return nil
	}
	return fmt.Errorf("the answer of %s %w. When the vendor has it all the same, correct a copy of the specification in the repo of the plan, and name that file in the plan", id, errNoField)
}

func hasField(d protoreflect.MessageDescriptor, steps []string) bool {
	if slices.Contains([]protoreflect.FullName{"google.protobuf.Any", "google.protobuf.Struct", "google.protobuf.Value", "google.protobuf.ListValue"}, d.FullName()) {
		return true // anything can stand in it
	}
	name := strings.TrimSuffix(steps[0], "[]")
	f := cmp.Or(d.Fields().ByName(protoreflect.Name(name)), d.Fields().ByJSONName(name))
	switch {
	case f == nil:
		return false
	case len(steps) == 1:
		return true
	case f.IsMap(): // its keys are data: a plugin names one, or takes the values as a list
		in, isList := f.MapValue().Message(), strings.HasSuffix(steps[0], "[]")
		return in == nil || !isList && (len(steps) == 2 || hasField(in, steps[2:])) || hasField(in, steps[1:])
	}
	return f.Message() != nil && hasField(f.Message(), steps[1:])
}
