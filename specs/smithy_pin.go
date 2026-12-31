package specs

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// awsProtocols are the forms in which AWS's clients speak to a service, the one that they take first when a service has several.
var awsProtocols = []string{"smithy.protocols#rpcv2Cbor", "aws.protocols#awsJson1_0", "aws.protocols#awsJson1_1", "aws.protocols#restJson1", "aws.protocols#restXml", "aws.protocols#awsQuery", "aws.protocols#ec2Query"}

// protocol is the form that the clients of the service take; empty for one that nobody here knows.
func (m *smithy) protocol() string {
	for _, one := range awsProtocols {
		if m.service.traits[one] != nil {
			return one
		}
	}
	return ""
}

// speaks tells why the harness cannot play the service, whatever its operations are.
func (m *smithy) speaks() error {
	switch m.protocol() {
	case "aws.protocols#awsJson1_0", "aws.protocols#awsJson1_1":
		return nil
	case "":
		return fmt.Errorf("the service %s has no protocol of AWS that the harness knows", m.service.name)
	}
	_, name, _ := strings.Cut(m.protocol(), "#")
	return fmt.Errorf("the service %s speaks %s, and the harness has awsJson1_0 and awsJson1_1 so far", m.service.name, name)
}

// fits tells why the harness cannot play an operation that the model has.
func (m *smithy) fits(id string) error {
	if err := m.speaks(); err != nil {
		return err
	}
	for _, content := range []string{"input", "output"} {
		for _, of := range m.reached(m.operations[id].refers(content).target) {
			s := m.shape(of)
			if s.has(core + "streaming") {
				return fmt.Errorf("has a stream in its %s, which the harness does not support", content)
			}
			for _, member := range s.members {
				if member.traits[core+"streaming"] != nil {
					return fmt.Errorf("has a stream in its %s, which the harness does not support", content)
				}
			}
		}
	}
	return nil
}

// reached lists the shapes that these lead to, themselves included, and none of the language itself.
func (m *smithy) reached(from ...string) []string {
	seen := map[string]bool{}
	for len(from) > 0 {
		id := from[len(from)-1]
		from = from[:len(from)-1]
		s := m.shapes[id]
		if s == nil || seen[id] {
			continue
		}
		seen[id] = true
		for _, member := range s.members {
			from = append(from, member.target)
		}
		for _, key := range []string{"input", "output", "errors"} {
			from = append(from, targets(s.flat[key])...)
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

// inSubset tells whether a trait stays in a subset: those for readers go, and what a policy of IAM would need. The names that
// a service has elsewhere in AWS stay.
func inSubset(trait string) bool {
	return trait == "aws.api#service" || !forReaders[trait] && !strings.HasPrefix(trait, "aws.iam#")
}

// cut gives a part of a shape without the traits that no subset has.
func cut(of map[string]any) map[string]any {
	out := maps.Clone(of)
	traits := maps.Clone(object(of["traits"]))
	maps.DeleteFunc(traits, func(name string, _ any) bool { return !inSubset(name) })
	if delete(out, "traits"); len(traits) > 0 {
		out["traits"] = traits
	}
	return out
}

// subset is a model again: the service with the operations of the scope, and the shapes that they lead to. Mixins and apply
// statements are worked in, and an operation of a resource is one of the service.
func (m *smithy) subset(scope []contract.ScopeOperation) ([]byte, error) {
	ids := map[*smithyShape]string{}
	for id, s := range m.shapes {
		ids[s] = id
	}
	operations := []string{}
	for _, op := range scope {
		s := m.operations[op.ID]
		if s == nil {
			return nil, &UnknownOperationError{ID: op.ID}
		}
		if err := m.fits(op.ID); err != nil {
			return nil, fmt.Errorf("%s: %w", op.ID, err)
		}
		operations = append(operations, ids[s])
	}
	slices.Sort(operations)
	refs := []any{}
	for _, id := range slices.Compact(operations) {
		refs = append(refs, map[string]any{"target": id})
	}
	service := cut(m.service.flat)
	for _, key := range append([]string{"resources"}, boundBy...) {
		delete(service, key)
	}
	service["operations"] = refs
	shapes := map[string]any{ids[m.service]: service}
	for _, id := range m.reached(append(operations, targets(service["errors"])...)...) {
		flat := cut(m.flat[id])
		if members := object(flat["members"]); members != nil {
			list := map[string]any{}
			for name, member := range members {
				list[name] = cut(object(member))
			}
			flat["members"] = list
		}
		for _, key := range []string{"member", "key", "value"} {
			if member := object(flat[key]); member != nil {
				flat[key] = cut(member)
			}
		}
		shapes[id] = flat
	}
	if rename := object(service["rename"]); rename != nil { // of shapes that are not all there any more
		rename = maps.Clone(rename)
		maps.DeleteFunc(rename, func(id string, _ any) bool { return shapes[id] == nil })
		if delete(service, "rename"); len(rename) > 0 {
			service["rename"] = rename
		}
	}
	return contract.JSON(map[string]any{formatSmithy: "2.0", "shapes": shapes})
}

// derive has no use for an envelope: the errors of a service of AWS have the form of its protocol.
func (m *smithy) derive(scope []contract.ScopeOperation, _ string) (*Derived, error) {
	out := &Derived{Format: contract.FormatSmithy, Transforms: []string{}, UncheckedPatterns: []string{}}
	var err error
	if out.Subset, err = m.subset(scope); err != nil {
		return nil, err
	}
	if out.Index, err = contract.JSON(contract.Index{Format: contract.FormatSmithy, Operations: m.index()}); err != nil {
		return nil, err
	}
	again, err := read(out.Subset)
	if err == nil {
		err = again.madeFor(scope, &contract.Spec{SubsetData: out.Subset})
	}
	if err != nil {
		return nil, fmt.Errorf("the subset cannot be read by itself: %w", err)
	}
	return out, nil
}

// index lists the operations. A protocol that has one address for all of them gives each the same.
func (m *smithy) index() []contract.IndexOperation {
	out := []contract.IndexOperation{}
	for _, name := range slices.Sorted(maps.Keys(m.operations)) {
		out = append(out, contract.IndexOperation{ID: name, Method: http.MethodPost, Path: "/"})
	}
	return out
}

func (m *smithy) offers(op contract.ScopeOperation) (what string, ok bool) {
	return op.ID, m.operations[op.ID] != nil
}

// near helps with an id that is not there: AWS writes one with the service before it too, and others in another case.
func (m *smithy) near(id string) string {
	short := id[strings.LastIndexAny(id, ".:#/")+1:]
	for _, name := range slices.Sorted(maps.Keys(m.operations)) {
		if strings.EqualFold(name, short) {
			return ". Its id is " + name
		}
	}
	return ""
}

// declares looks at the errors of an operation and of its service. One without a status has 400, or 500 when it is the
// server's fault.
func (m *smithy) declares(id string, status int) bool {
	op := m.operations[id]
	return op != nil && slices.ContainsFunc(slices.Concat(targets(m.service.flat["errors"]), targets(op.flat["errors"])), func(id string) bool {
		return m.statusOf(m.shape(id)) == status
	})
}

func (m *smithy) statusOf(s *smithyShape) int {
	if code, ok := s.traits[core+"httpError"].(json.Number); ok {
		if n, err := code.Int64(); err == nil {
			return int(n)
		}
	}
	if s.traits[core+"error"] == "server" {
		return http.StatusInternalServerError
	}
	return http.StatusBadRequest
}

// madeFor takes the scope out of the subset, which has to give the subset again.
func (m *smithy) madeFor(scope []contract.ScopeOperation, spec *contract.Spec) error {
	again, err := m.subset(scope)
	if err != nil {
		return mismatch("%s: does not have what the scope needs: %v; run harness spec pin", spec.Subset.Path, err)
	}
	if !bytes.Equal(again, spec.SubsetData) {
		return mismatch("%s: was not made for the scope as it is now; run harness spec pin", spec.Subset.Path)
	}
	return nil
}

// pagesOf says what is odd about the pages that a plan has for an operation.
func (m *smithy) pagesOf(op contract.ScopeOperation) string {
	switch paged := m.paging(m.operations[op.ID]) != nil; {
	case paged && op.Pagination == contract.PaginationNone:
		return "the model says that its answer comes in pages, and the plan has pagination: none, so nobody finds out when a client reads the first one only"
	case !paged && op.Pagination == contract.PaginationCursor:
		return "the model does not say how its pages go on, so " + contract.ConfigFile + " has to, with cursor, size and next for it under pages"
	}
	return ""
}

// answers looks for a field of the input in what an operation answers. The first step of the path is the plugin's own name for
// the answer, or for the thing in it that AWS wraps in a member of its own. A plugin writes KeyAlgorithm as key_algorithm too.
func (m *smithy) answers(id, rest string) error {
	if rest == "" {
		return nil
	}
	steps := strings.Split(rest, ".")
	output := m.shape(m.operations[id].refers("output").target)
	starts := []*smithyShape{output}
	for range 2 { // CloudFront has its lists in an object of their own
		for _, s := range slices.Clone(starts) {
			for _, name := range slices.Sorted(maps.Keys(s.members)) {
				if in := m.items(s.members[name]); (in.kind == "structure" || in.kind == "union") && !slices.Contains(starts, in) {
					starts = append(starts, in)
				}
			}
		}
	}
	if slices.ContainsFunc(starts, func(s *smithyShape) bool { return m.hasField(s, steps) }) {
		return nil
	}
	return fmt.Errorf("the answer of %s %w. When AWS has it all the same, correct a copy of the model in the repo of the plan, and name that file in the plan", id, errNoField)
}

// items is the shape of a member, or of the items when it is a list.
func (m *smithy) items(member smithyMember) *smithyShape {
	s := m.shape(member.target)
	for range 10 { // a list of lists that never ends has nothing in it
		if s.kind != "list" {
			break
		}
		s = m.shape(s.members[listItem].target)
	}
	return s
}

func (m *smithy) hasField(s *smithyShape, steps []string) bool {
	switch s.kind {
	case "document":
		return true // anything can stand in it
	case "map": // its keys are data: a plugin names one, or takes the values as a list
		in := m.items(s.members[mapValue])
		return len(steps) == 1 || m.hasField(in, steps[1:]) || m.hasField(in, steps)
	}
	name := plainName(steps[0])
	for member, to := range s.members {
		if plainName(member) == name {
			return len(steps) == 1 || m.hasField(m.items(to), steps[1:])
		}
	}
	return false
}

var plainer = strings.NewReplacer("_", "", "-", "", "[]", "")

// plainName is a name without what a plugin's own way to write it changes.
func plainName(name string) string { return strings.ToLower(plainer.Replace(name)) }

// SmithyProposal is what a model tells of harness.yaml, for the operations of a scope.
type SmithyProposal struct {
	Host       string // of the service, in one region
	Resources  []contract.Resource
	Notes      []string // what a person has to write or to check
	Operations []contract.IndexOperation
}

// ProposeSmithy reads a model for what a person would look up in it.
func ProposeSmithy(data []byte, ops []contract.ScopeOperation) (*SmithyProposal, error) {
	doc, err := tree(data)
	if err != nil {
		return nil, err
	}
	if doc[formatSmithy] == nil {
		return nil, errors.New("the specification is no Smithy model")
	}
	m, err := parseSmithy(doc)
	if err != nil {
		return nil, err
	}
	service := object(m.service.traits["aws.api#service"])
	name := strings.ToLower(fmt.Sprint(cmp.Or(service["endpointPrefix"], object(m.service.traits["aws.auth#sigv4"])["name"], any(m.service.name))))
	out := &SmithyProposal{Host: name + ".us-east-1.amazonaws.com", Operations: m.index()}
	named := map[string]string{}
	for _, op := range ops {
		if m.operations[op.ID] == nil {
			return nil, &UnknownOperationError{ID: op.ID}
		}
		if op.Use != contract.UseRead {
			continue
		}
		found := false
		output := m.shape(m.operations[op.ID].refers("output").target)
		for _, member := range slices.Sorted(maps.Keys(output.members)) {
			id := output.members[member].target
			if s := m.shape(id); s.kind == "list" {
				id = s.members[listItem].target
			}
			s := m.shapes[id]
			if s == nil || s.kind != "structure" || keyOfShape(s) == "" {
				continue
			}
			found = true
			label := labelOf(s.name)
			if named[label] == "" {
				named[label] = id
				out.Resources = append(out.Resources, contract.Resource{Name: label, Schema: id, Key: []string{keyOfShape(s)}})
			}
		}
		if !found {
			out.Notes = append(out.Notes, fmt.Sprintf("nothing in the answer of %s has a member that tells its objects apart, such as an ARN: write its resource in %s", op.ID, contract.ConfigFile))
		}
	}
	return out, nil
}

// keyOfShape is the member that tells two objects apart: the ARN, the id or the name that begins as the shape does, such as
// CertificateArn of CertificateDetail, or one that is called just so.
func keyOfShape(s *smithyShape) string {
	shape := strings.ToLower(s.name)
	for _, ending := range []string{"arn", "id", "name"} {
		for _, member := range slices.Sorted(maps.Keys(s.members)) {
			if before, ok := strings.CutSuffix(strings.ToLower(member), ending); ok && strings.HasPrefix(shape, before) {
				return member
			}
		}
	}
	return ""
}
