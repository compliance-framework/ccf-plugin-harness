package specs

import (
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// smithyDiffer compares one operation of two models. A place in it is written with the names of the members, and
// begins with input, output or an error: input/filter/tagStatus, output/repositories/[]/repositoryArn.
type smithyDiffer struct {
	a, b    *smithy
	op      string
	changes []contract.SpecChange
	listed  map[[2]string]int // where a change is in changes, by what it is and where
	done    map[pairOfShapes]bool
	todo    []smithyWalk
	named   map[string]bool // the unknown traits that were listed
	spent   *budget
	err     error // the comparison did not come to its end, and says nothing
}

// pairOfShapes are two shapes in one content, compared but for some of their traits.
type pairOfShapes struct{ content, before, after, without string }

type smithyWalk struct {
	at            *spot
	before, after smithyMember
}

// spot is a place, which is written only when something is listed there: the way through shapes that refer to each other
// can be long.
type spot struct {
	up     *spot
	name   string
	length int
}

func top(name string) *spot { return &spot{nil, name, len(name)} }

func (p *spot) to(name string) *spot { return &spot{p, name, p.length + 1 + len(name)} }

func (p *spot) String() string {
	out := make([]byte, p.length)
	for end := p.length; p != nil; p = p.up {
		end -= copy(out[end-len(p.name):], p.name)
		if p.up != nil {
			end--
			out[end] = '/'
		}
	}
	return string(out)
}

// budget bounds a comparison. Two circles of shapes have as many pairs as the length of the one times that of the
// other, so a small file can ask for more than a machine has. The largest operation of AWS takes a small part of it.
type budget struct{ steps, listed, total int }

// step counts work, about one for each part of a schema that is looked at.
func (b *budget) step(n int) error {
	b.steps, b.total = b.steps+n, b.total+n
	if b.total > maxTotal {
		return errTooMuch
	}
	if b.steps > maxSteps {
		return errTooFar
	}
	return nil
}

// stepOfAll counts work that belongs to no single operation.
func (b *budget) stepOfAll(n int) error {
	b.steps = 0
	if b.total += n; b.total > maxTotal {
		return errTooMuch
	}
	return nil
}

// list counts the bytes of a place that is reported.
func (b *budget) list(n int) error {
	if b.listed+n > maxListed {
		return errTooMuch
	}
	b.listed += n
	return nil
}

const (
	maxSteps  = 200_000   // the members that one operation compares
	maxTotal  = 5_000_000 // and all operations together
	maxListed = 32 << 20  // the bytes of all places
)

var (
	errTooFar  = errors.New("its shapes refer to each other in too many ways to be compared")
	errTooMuch = errors.New("the two versions differ, or their shapes refer to each other, in more ways than can be followed")
)

func newSmithyDiffer(a, b *smithy, op string) *smithyDiffer {
	return &smithyDiffer{a: a, b: b, op: op, listed: map[[2]string]int{}, done: map[pairOfShapes]bool{}, named: map[string]bool{}, spent: &budget{}}
}

// asked is what a change of a member means for what a client sends: every member of an input is a parameter. In what
// it reads they are fields, as in the other formats.
var asked = side{contract.ParamAdded, contract.ParamRemoved, contract.ParamChanged, true}

// add lists a change. What is said twice of one place is one change, and breaking when either is.
func (d *smithyDiffer) add(change, at string, breaking bool) {
	what := [2]string{change, at}
	if i, ok := d.listed[what]; ok {
		d.changes[i].Breaking = d.changes[i].Breaking || breaking
		return
	}
	d.listed[what] = len(d.changes)
	d.changes = append(d.changes, contract.SpecChange{Op: d.op, Change: change, At: at, Breaking: breaking})
}

// mark lists a change at a place, with a word on it.
func (d *smithyDiffer) mark(change string, at *spot, word string, breaking bool) {
	if d.err = cmp.Or(d.err, d.spent.list(at.length+len(word))); d.err != nil {
		return
	}
	d.add(change, at.String()+word, breaking)
}

// forReaders are the traits that change nothing on the wire, neither in what may be sent nor in what may come back. They
// are for whoever reads the documentation, writes a client, a resource of a template or a policy, or finds the host.
var forReaders = set(core, "documentation", "examples", "externalDocumentation", "title", "tags", "since", "unstable", "recommended", "deprecated", "internal", "private",
	"suppress", "references", "resourceIdentifier", "property", "notProperty", "nestedProperties", "noReplace", "input", "output", "clientOptional", "addedDefault",
	"idempotencyToken", "idempotent", "readonly", "retryable", "mixin", "trait", "unitType").
	and("smithy.test#", "smokeTests", "httpRequestTests", "httpResponseTests", "httpMalformedRequestTests").
	and("smithy.waiters#", "waitable").
	and("smithy.rules#", "endpointRuleSet", "endpointBdd", "endpointTests", "clientContextParams", "staticContextParams", "operationContextParams", "contextParam").
	and("aws.api#", "service", "arn", "arnReference", "data", "taggable", "tagEnabled", "controlPlane", "dataPlane").
	and("aws.iam#", "conditionKeys", "conditionKeyValue", "defineConditionKeys", "disableConditionKeyInference", "supportedPrincipalTypes", "iamResource",
		"serviceResolvedConditionKeys", "actionPermissionDescription").
	and("aws.cloudformation#", "cfnResource", "cfnMutability", "cfnName", "cfnExcludeProperty", "cfnAdditionalIdentifier", "cfnDefaultValue").
	and("aws.endpoints#", "standardRegionalEndpoints", "standardPartitionalEndpoints", "dualStackOnlyEndpoints", "endpointsModifier", "rulesBasedEndpoints")

// ofTheWire are the traits that say how a value is written, and where. Any change of one breaks.
var ofTheWire = set(core, "httpHeader", "httpLabel", "httpPayload", "httpPrefixHeaders", "httpQuery", "httpQueryParams", "httpResponseCode", "hostLabel", "eventHeader",
	"eventPayload", "error", "jsonName", "mediaType", "requiresLength", "streaming", "timestampFormat", "xmlAttribute", "xmlFlattened", "xmlName", "xmlNamespace").
	and("aws.protocols#", "awsQueryError", "ec2QueryName").
	and("aws.customizations#", "s3UnwrappedXmlOutput")

// limits are the traits that say which values there are. They tell whether a newer one lets everything through that
// the older one did.
var limits = map[string]func(was, is any) bool{
	core + "length":      func(was, is any) bool { return looserBounds(fromZero(was), fromZero(is)) },
	core + "range":       looserBounds,
	core + "pattern":     func(_, is any) bool { return is == nil }, // nobody can tell which of two takes more
	core + "uniqueItems": func(_, is any) bool { return is == nil },
	core + "sensitive":   func(_, is any) bool { return is == nil }, // whoever writes such a value to a log is wrong now
	core + "sparse":      func(was, _ any) bool { return was == nil },
}

type traitSet map[string]bool

func set(space string, names ...string) traitSet { return traitSet{}.and(space, names...) }

func (s traitSet) and(space string, names ...string) traitSet {
	for _, name := range names {
		s[space+name] = true
	}
	return s
}

// notInherited are the traits of a shape that say nothing of a member that refers to it. A member repeats the
// default, and the name is that of the shape as a whole document.
var notInherited = set(core, "default", "httpError", "xmlName")

// content compares the input, the output or an error, those places that are nearest first.
func (d *smithyDiffer) content(at string, before, after smithyMember, s side) {
	d.todo = []smithyWalk{{top(at), before, after}}
	for len(d.todo) > 0 && d.err == nil {
		next := d.todo[0]
		d.todo = d.todo[1:]
		d.value(at, next.at, next.before, next.after, s)
	}
}

// value compares the shapes that two members refer to, whatever their names are. A change of one is listed once for each
// content. Shapes refer to each other in circles.
func (d *smithyDiffer) value(content string, at *spot, x, y smithyMember, s side) {
	p, q := d.a.shape(x.target), d.b.shape(y.target)
	var instead []string // the traits of the shapes in whose place the member has its own
	for _, name := range keys(p.traits, q.traits) {
		if x.traits[name] != nil || y.traits[name] != nil || notInherited[name] {
			instead = append(instead, name)
		}
	}
	this := pairOfShapes{content, x.target, y.target, strings.Join(instead, " ")}
	if d.done[this] {
		return
	}
	d.done[this] = true
	if d.err = d.spent.step(1 + len(p.members) + len(q.members)); d.err != nil {
		return
	}
	if p.kind != q.kind {
		d.mark(s.changed, at, "", !s.sent || !wider(p.kind, q.kind))
	}
	for _, name := range keys(p.traits, q.traits) {
		if !slices.Contains(instead, name) {
			d.trait(at, name, p.traits[name], q.traits[name], s)
		}
	}
	d.values(at, p, q, s)
	if p.kind != q.kind {
		return // what one has inside is not what the other has
	}
	for _, name := range keys(p.members, q.members) {
		at := at.to(name)
		was, there := p.members[name]
		is, still := q.members[name]
		switch {
		case !still:
			d.mark(s.removed, at, "", true)
		case !there:
			// Exactly one member of a union is there, so who reads a new one finds none of those it knows.
			d.mark(s.added, at, "", is.has("required") && !is.has("default") || q.kind == "union" && !s.sent)
		default:
			d.member(at, name, was, is, s)
			d.todo = append(d.todo, smithyWalk{at, was, is})
		}
	}
}

func (m smithyMember) has(trait string) bool { return m.traits[core+trait] != nil }

// member compares what two members say themselves, or their shapes in their place.
func (d *smithyDiffer) member(at *spot, name string, x, y smithyMember, s side) {
	if x.has("required") != y.has("required") {
		d.mark(s.changed, at, "", !s.sent || y.has("required"))
	}
	if was, is := x.traits[core+"default"], y.traits[core+"default"]; written(was) != written(is) { // null is none
		// A default for what had to be given before changes nothing for whoever gives it.
		d.mark(s.changed, at, "", !s.sent || was != nil || !x.has("required"))
	}
	for _, trait := range keys(x.traits, y.traits) {
		if trait != core+"required" && trait != core+"default" {
			d.trait(at, trait, d.a.said(name, x, trait), d.b.said(name, y, trait), s)
		}
	}
}

// said gives what holds for a member: its own trait, or that of its shape, or what is so without one.
func (m *smithy) said(name string, x smithyMember, trait string) any {
	if own := x.traits[trait]; own != nil {
		return own
	}
	if trait == core+"xmlName" || trait == core+"jsonName" {
		if names := map[string]string{listItem: "member", mapKey: "key", mapValue: "value"}; names[name] != "" {
			return names[name]
		}
		return name
	}
	return m.shape(x.target).traits[trait]
}

// trait compares one trait of a place. One that nobody here knows is listed by its name, and once: when a vendor begins to
// use it, it is mostly everywhere.
func (d *smithyDiffer) trait(at *spot, name string, was, is any, s side) {
	if forReaders[name] || written(was) == written(is) {
		return
	}
	looser, limit := limits[name]
	switch {
	case limit:
		if harmless := looser(was, is); !harmless || !looser(is, was) { // or else they say the same in two ways
			d.mark(s.changed, at, "", !s.sent || !harmless)
		}
	case ofTheWire[name]:
		d.mark(s.changed, at, " ("+bare(name)+")", true)
	case !d.named[name]:
		d.named[name] = true
		d.mark(s.changed, at, " ("+bare(name)+")", true)
	}
}

// bare leaves out the namespace that every reader of a model knows.
func bare(trait string) string { return strings.TrimPrefix(trait, core) }

// values compares what two enums have, one of which can be a plain string or number now.
func (d *smithyDiffer) values(at *spot, p, q *smithyShape, s side) {
	fewer := q.values != nil && p.values == nil
	for value := range p.values {
		if _, still := q.values[value]; q.values != nil && !still {
			fewer = true
		}
	}
	if fewer || (p.values == nil) != (q.values == nil) || len(p.values) != len(q.values) {
		d.mark(s.changed, at, "", !s.sent || fewer)
	}
	for _, value := range keys(p.values, q.values) {
		was, there := p.values[value]
		is, still := q.values[value]
		for _, name := range keys(was.traits, is.traits) {
			if there && still {
				d.trait(at, name, was.traits[name], is.traits[name], s)
			}
		}
	}
}

// numbers are the types of numbers, each of which holds all of those before it.
var numbers = [][]string{{"byte", "short", "integer", "long", "bigInteger"}, {"float", "double", "bigDecimal"}}

// wider tells whether every number of the older type is one of the newer type.
func wider(older, newer string) bool {
	for _, list := range numbers {
		if i := slices.Index(list, older); i >= 0 && slices.Index(list, newer) > i {
			return true
		}
	}
	return false
}

// looserBounds compares two traits with a min and a max, both of which can be missing.
func looserBounds(was, is any) bool {
	for _, end := range []struct {
		key  string
		sign int
	}{{"min", 1}, {"max", -1}} {
		x, there := object(was)[end.key]
		y, limited := object(is)[end.key]
		if !limited {
			continue
		}
		if !there {
			return false
		}
		p, ok := number(x)
		q, too := number(y)
		if !ok || !too || p.Cmp(q)*end.sign < 0 {
			return false
		}
	}
	return true
}

// fromZero gives a length the end that every length has.
func fromZero(length any) any {
	out := map[string]any{"min": json.Number("0")}
	maps.Copy(out, object(length))
	return out
}

func number(v any) (*big.Rat, bool) {
	n, ok := v.(json.Number)
	if !ok || !plainNumber.MatchString(n.String()) {
		return nil, false
	}
	return new(big.Rat).SetString(n.String())
}
