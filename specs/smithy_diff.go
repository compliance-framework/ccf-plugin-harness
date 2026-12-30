package specs

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func (m *smithy) compareAll(newer versioned, ids []string, spent *budget) (*wideDiff, error) {
	return compareEach(m, newer, ids, spent)
}

// uncompared names the rules that find the host. They are a program, which a new region changes too.
func (m *smithy) uncompared(newer versioned, _ []string, _ bool, _ *budget) ([]string, error) {
	b, ok := newer.(*smithy)
	if !ok {
		return nil, nil
	}
	changed := map[string]bool{}
	look := func(x, y map[string]any) {
		for _, rule := range keys(x, y) {
			if isHostRule(rule) && written(x[rule]) != written(y[rule]) {
				changed[rule] = true
			}
		}
	}
	look(m.service.traits, b.service.traits)
	// The namespace can be another one now, and a shape there have the same name.
	named := map[string]*smithyShape{}
	for _, id := range slices.Sorted(maps.Keys(b.shapes)) {
		named[local(id)] = b.shapes[id]
	}
	for id, x := range m.shapes {
		y := b.shapes[id]
		if y == nil {
			y = named[local(id)]
		}
		if y == nil || x == m.service || y == b.service {
			continue
		}
		look(x.traits, y.traits)
		for name, member := range x.members {
			if other, ok := y.members[name]; ok {
				look(member.traits, other.traits)
			}
		}
	}
	if len(changed) == 0 {
		return nil, nil
	}
	return []string{"the rules that find the host of the service have changed, and they are not compared: " + strings.Join(slices.Sorted(maps.Keys(changed)), ", ")}, nil
}

// isHostRule leaves out a trait that nobody here knows, which counts as every such one does.
func isHostRule(trait string) bool {
	return forReaders[trait] && trait != "smithy.rules#endpointTests" && (strings.HasPrefix(trait, "smithy.rules#") || strings.HasPrefix(trait, "aws.endpoints#"))
}

func (m *smithy) compare(newer versioned, op contract.ScopeOperation, spent *budget) ([]contract.SpecChange, error) {
	id := op.ID
	b, ok := newer.(*smithy)
	if !ok {
		return nil, &UnreadableError{id, errors.New("is in two versions of different formats")}
	}
	d := newSmithyDiffer(m, b, id)
	d.spent = spent
	d.operation(m.operations[id], b.operations[id])
	if d.err != nil {
		return nil, &UnreadableError{id, d.err}
	}
	return d.changes, nil
}

func (d *smithyDiffer) operation(x, y *smithyShape) {
	method, path := x.address()
	if m, p := y.address(); m != method || p != path {
		d.add(contract.OperationRemoved, "is now "+cmp.Or(strings.TrimSpace(m+" "+p), "without a path"), true)
	}
	d.content("input", x.refers("input"), y.refers("input"), asked)
	d.request(x, y)
	d.security(x, y)
	if was, is := successOf(x), successOf(y); was != is {
		d.add(contract.StatusRemoved, was, true)
		d.add(contract.StatusAdded, is, false)
	}
	d.content("output", x.refers("output"), y.refers("output"), response)
	d.others(d.a.service, d.b.service, func(name string) bool { return isProtocol(name) || isWayIn(name) })
	d.others(x, y, func(string) bool { return false })
	d.pages(x, y)
	d.errors(x, y)
}

// others compares the traits of a service or an operation that are not looked at anywhere else.
func (d *smithyDiffer) others(x, y *smithyShape, elsewhere func(string) bool) {
	for _, name := range keys(x.traits, y.traits) {
		if !comparedElsewhere[name] && !ofTheRequest[name] && !elsewhere(name) {
			d.trait(top("output"), name, x.traits[name], y.traits[name], response)
		}
	}
}

// refers gives the input or the output of an operation, which has none when it says nothing.
func (s *smithyShape) refers(key string) smithyMember {
	if to := targets(s.flat[key]); len(to) == 1 {
		return smithyMember{target: to[0]}
	}
	return smithyMember{target: core + "Unit"}
}

func (s *smithyShape) has(trait string) bool { return s.traits[trait] != nil }

func successOf(op *smithyShape) string {
	if code := object(op.traits[core+"http"])["code"]; code != nil {
		return fmt.Sprint(code)
	}
	return "200"
}

// ofTheRequest are the traits of an operation or its service that say something of the request as a whole. Any change
// of one breaks.
var ofTheRequest = set(core, "endpoint", "httpChecksumRequired", "requestCompression", "xmlNamespace").
	and("aws.protocols#", "httpChecksum").
	and("aws.api#", "clientEndpointDiscovery", "clientDiscoveredEndpoint")

// comparedElsewhere are those that have a comparison of their own.
var comparedElsewhere = set(core, "http", "paginated", "auth", "optionalAuth").
	and("aws.auth#", "unsignedPayload").
	and("aws.iam#", "iamAction", "actionName", "requiredActions")

// isProtocol tells whether a trait of a service is a form in which it is spoken to.
func isProtocol(trait string) bool {
	return strings.HasPrefix(trait, "aws.protocols#") || strings.HasPrefix(trait, "smithy.protocols#")
}

// isWayIn tells whether a trait of a service is a way to sign in.
func isWayIn(trait string) bool {
	return strings.HasPrefix(trait, "aws.auth#") || slices.Contains([]string{"httpBasicAuth", "httpDigestAuth", "httpBearerAuth", "httpApiKeyAuth"}, strings.TrimPrefix(trait, core))
}

// isRestXML tells whether a service has XML documents that begin with the name of a shape.
func (m *smithy) isRestXML() bool { return m.service.traits["aws.protocols#restXml"] != nil }

// The protocols whose requests have no name of the service in them, or no version. Of any other one that is not known.
var (
	withoutName    = set("aws.protocols#", "awsQuery", "awsQueryCompatible", "ec2Query", "restJson1", "restXml")
	withoutVersion = set("aws.protocols#", "awsJson1_0", "awsJson1_1", "restJson1", "restXml").and("smithy.protocols#", "rpcv2Cbor")
)

// sends tells whether a service has a protocol that is not among these, or none that is known.
func (m *smithy) sends(without traitSet) bool {
	none := true
	for trait := range m.service.traits {
		if isProtocol(trait) {
			none = false
			if !without[trait] {
				return true
			}
		}
	}
	return none
}

// request compares what belongs to no member of the input. It is all of the body: the form in which it is written, and
// the words in it, or in a header beside it, that say which operation of which service is meant.
func (d *smithyDiffer) request(x, y *smithyShape) {
	changed := func(what string, breaking bool) { d.add(contract.BodyChanged, "input ("+what+")", breaking) }
	was, is := d.a.service, d.b.service
	for _, name := range keys(was.traits, is.traits) {
		if isProtocol(name) && written(was.traits[name]) != written(is.traits[name]) {
			changed(name, was.has(name)) // one more harms nobody
		}
	}
	if d.a.sends(withoutName) && was.name != is.name {
		changed("the name of the service", true)
	}
	if d.a.sends(withoutVersion) && d.a.version("") != d.b.version("") {
		changed("the version of the service", true)
	}
	for _, key := range []string{"endpointPrefix", "arnNamespace"} { // its host, and how its permissions and resources begin
		if written(object(was.traits["aws.api#service"])[key]) != written(object(is.traits["aws.api#service"])[key]) {
			changed(key, true)
		}
	}
	for _, name := range keys(ofTheRequest, nil) {
		for _, of := range [][2]*smithyShape{{was, is}, {x, y}} {
			if written(of[0].traits[name]) != written(of[1].traits[name]) {
				changed(bare(name), true)
			}
		}
	}
	if d.a.isRestXML() && d.b.isRestXML() {
		if d.a.root(x.refers("input")) != d.b.root(y.refers("input")) {
			changed("xmlName", true)
		}
		if d.a.root(x.refers("output")) != d.b.root(y.refers("output")) {
			d.add(contract.ResponseFieldChanged, "output (xmlName)", true)
		}
	}
}

// root is the name of the element that an XML body begins with, and empty for a body that is none. There, and in no
// other place but an error, the name of a shape is seen.
func (m *smithy) root(content smithyMember) string {
	s, inBody := m.shape(content.target), false
	for _, name := range slices.Sorted(maps.Keys(s.members)) {
		member := s.members[name]
		if member.has("httpPayload") {
			target := m.shape(member.target)
			if target.kind != "structure" && target.kind != "union" {
				return ""
			}
			return fmt.Sprint(cmp.Or(member.traits[core+"xmlName"], target.traits[core+"xmlName"], any(target.name)))
		}
		if !slices.ContainsFunc([]string{"httpHeader", "httpLabel", "httpPrefixHeaders", "httpQuery", "httpQueryParams", "httpResponseCode"}, member.has) {
			inBody = true
		}
	}
	if !inBody {
		return ""
	}
	return fmt.Sprint(cmp.Or(s.traits[core+"xmlName"], any(s.name)))
}

// security compares how a client can sign in, and which permissions it has to have.
func (d *smithyDiffer) security(x, y *smithyShape) {
	was, is := d.a.waysIn(x), d.b.waysIn(y)
	unsigned := written(x.traits["aws.auth#unsignedPayload"]) != written(y.traits["aws.auth#unsignedPayload"])
	if unsigned || !maps.Equal(was, is) {
		d.add(contract.SecurityChanged, "security", unsigned || !within(was, is))
	}
	if was, is := permissions(x), permissions(y); !maps.Equal(was, is) { // to need less harms nobody
		d.add(contract.SecurityChanged, "permissions", !within(is, was))
	}
}

func within(some, all map[string]bool) bool {
	for one := range some {
		if !all[one] {
			return false
		}
	}
	return true
}

// waysIn lists the ways to sign in that an operation takes: its own, or those of its service. An empty one is to
// come without a name.
func (m *smithy) waysIn(op *smithyShape) map[string]bool {
	out := map[string]bool{}
	list, chosen := op.traits[core+"auth"].([]any)
	if !chosen {
		list, chosen = m.service.traits[core+"auth"].([]any)
	}
	if !chosen {
		for trait := range m.service.traits {
			if isWayIn(trait) {
				list = append(list, trait)
			}
		}
	}
	for _, scheme := range list {
		name := fmt.Sprint(scheme)
		out[name+" "+written(m.service.traits[name])] = true
	}
	if len(list) == 0 || op.has(core+"optionalAuth") {
		out[""] = true
	}
	return out
}

// permissions are the actions that a policy has to allow. The first is called as the operation when nothing else is
// said, so a model that begins to describe its actions has not changed by that.
func permissions(op *smithyShape) map[string]bool {
	action := object(op.traits["aws.iam#iamAction"])
	out := map[string]bool{fmt.Sprint(cmp.Or(action["name"], op.traits["aws.iam#actionName"], any(op.name))): true}
	for _, list := range []any{action["requiredActions"], op.traits["aws.iam#requiredActions"]} {
		more, _ := list.([]any)
		for _, one := range more {
			out[fmt.Sprint(one)] = true
		}
	}
	return out
}

// pages compares how an answer goes on. An operation that begins to give its answer in pages is wrong for whoever reads
// one only. Where both versions have the tokens of the pages, only the description is new.
func (d *smithyDiffer) pages(x, y *smithyShape) {
	was, is := d.a.paging(x), d.b.paging(y)
	if written(was) == written(is) {
		return
	}
	if was == nil || is == nil {
		one := was
		if was == nil {
			one = is
		}
		in, out := fmt.Sprint(one["inputToken"]), fmt.Sprint(one["outputToken"])
		if d.a.leads(x.refers("input"), in) && d.b.leads(y.refers("input"), in) && d.a.leads(x.refers("output"), out) && d.b.leads(y.refers("output"), out) {
			return
		}
	}
	d.add(contract.ResponseFieldChanged, "output (paginated)", true)
}

// paging is the trait of an operation, with what its service says for all. It is nil without one.
func (m *smithy) paging(op *smithyShape) map[string]any {
	own := object(op.traits[core+"paginated"])
	if own == nil {
		return nil
	}
	out := map[string]any{}
	maps.Copy(out, object(m.service.traits[core+"paginated"]))
	maps.Copy(out, own)
	return out
}

// leads tells whether a structure has a member behind a path such as list.marker.
func (m *smithy) leads(from smithyMember, path string) bool {
	for _, name := range strings.Split(path, ".") {
		next, ok := m.shape(from.target).members[name]
		if !ok {
			return false
		}
		from = next
	}
	return true
}

// errors compares the errors of an operation, those that its service has for all included. One with another status or
// name is another error.
func (d *smithyDiffer) errors(x, y *smithyShape) {
	was, is := d.a.errorsOf(x), d.b.errorsOf(y)
	for _, at := range keys(was, is) {
		switch {
		case is[at] == "":
			d.add(contract.StatusRemoved, at, true)
		case was[at] == "":
			d.add(contract.StatusAdded, at, false)
		default:
			d.content(at, smithyMember{target: was[at]}, smithyMember{target: is[at]}, response)
		}
	}
}

// errorsOf gives the shapes of the errors by status and name, such as 404 NoSuchEntityException. The query protocol has a
// status of its own, which stands behind the other one when they differ: a service can speak several protocols.
func (m *smithy) errorsOf(op *smithyShape) map[string]string {
	out := map[string]string{}
	for _, id := range slices.Concat(targets(m.service.flat["errors"]), targets(op.flat["errors"])) {
		s := m.shape(id)
		status := s.traits[core+"httpError"]
		if status == nil {
			status = json.Number(map[bool]string{true: "500", false: "400"}[s.traits[core+"error"] == "server"])
		}
		at := fmt.Sprint(status)
		if query := object(s.traits["aws.protocols#awsQueryError"])["httpResponseCode"]; query != nil && written(query) != written(status) {
			at += "/" + fmt.Sprint(query)
		}
		out[at+" "+fmt.Sprint(cmp.Or(object(m.service.flat["rename"])[id], any(s.name)))] = id
	}
	return out
}
