package policycheck

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/compliance-framework/api/pkg/policyeval"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/types"
)

// What an evaluation here cannot repeat, or not at another time. testdata/builtins.txt has every builtin of OPA with one of
// these or with none, and a test fails when OPA has one that nobody has judged.
const (
	outside = "outside" // it reaches the network or the process: policyeval.DeniedBuiltins
	schema  = "schema"  // it fetches a schema's $ref from elsewhere, and is harmless without one
	chance  = "chance"  // it gives something else each time
	clock   = "clock"   // it looks at the real clock, whatever the time of the evaluation is
	now     = "time"    // it goes by the time of the evaluation
	zone    = "zone"    // it can take the zone Local, which is that of the machine
)

func kindOf(builtin string) string {
	switch builtin {
	case "json.match_schema", "json.verify_schema":
		return schema
	case "rand.intn":
		return chance
	case "crypto.x509.parse_and_verify_certificates", "crypto.x509.parse_and_verify_certificates_with_options":
		return clock
	case "time.now_ns", "io.jwt.decode_verify":
		return now
	case "time.format", "time.date", "time.clock", "time.weekday", "time.add_date", "time.diff":
		return zone
	}
	if slices.Contains(policyeval.DeniedBuiltins, builtin) {
		return outside
	}
	return ""
}

var whys = map[string]string{
	outside: "reaches outside, and the harness evaluates without a way out",
	schema:  "has a schema with a $ref to another document, and the harness evaluates without a way out",
	chance:  "gives something else each time",
	clock:   "looks at the real clock, so no other time reaches it",
	now:     "goes by the time of the evaluation",
	zone:    "takes a zone",
}

// localZone is the name of the machine's zone in the functions for times.
const localZone = "Local"

// calls are those in a part of the source that matter here.
type calls struct {
	denied  []Denied            // no evaluation here can have them, whoever makes them
	schemas []Denied            // of which the schema is known when the policy runs. They are denied when a remote $ref is anywhere
	remote  bool                // there is one
	others  map[string][]Denied // chance, clock, now and zone: they matter to the policies that come to them
}

// look finds the calls in a module or a rule. It reads the source, so a name that the policy puts together from pieces stays
// hidden.
func look(file string, part any) *calls {
	c := &calls{others: map[string][]Denied{}}
	found := func(builtin string, args []*ast.Term, known bool, at *ast.Location) {
		kind := kindOf(builtin)
		if at == nil || kind == "" {
			return
		}
		one := Denied{Builtin: builtin, File: file, Row: at.Row, Why: whys[kind]}
		switch kind {
		case outside:
			c.denied = append(c.denied, one)
		case schema:
			value, err := any(nil), error(nil)
			if known = known && len(args) > 0 && args[len(args)-1].IsGround() && isLiteral(args[len(args)-1]); known {
				value, err = ast.JSON(args[len(args)-1].Value)
			}
			if builtin == "json.match_schema" && len(args) < 2 {
				known = false
			}
			switch {
			case !known || err != nil:
				c.schemas = append(c.schemas, one)
			case remoteRef(value):
				c.denied = append(c.denied, one)
			}
		case clock:
			if !hasOption(args, "CurrentTime") {
				c.others[kind] = append(c.others[kind], one)
			}
		case now:
			if !hasOption(args, "time") {
				c.others[kind] = append(c.others[kind], one)
			}
		case zone:
			if !known || slices.ContainsFunc(args, canBeLocal) {
				c.others[kind] = append(c.others[kind], one)
			}
		default:
			c.others[kind] = append(c.others[kind], one)
		}
	}
	walk(part, func(x any) {
		switch x := x.(type) {
		case *ast.Expr:
			if x.IsCall() {
				found(x.Operator().String(), x.Operands(), true, x.Location)
			}
		case *ast.With: // it can put a builtin in the place of another function
			found(x.Value.String(), nil, false, x.Location)
		case *ast.Term:
			switch v := x.Value.(type) {
			case ast.Call:
				if len(v) > 0 {
					found(v[0].String(), v[1:], true, x.Location)
				}
			case ast.Object:
				v.Foreach(func(key, value *ast.Term) {
					if text, isText := key.Value.(ast.String); isText && text == "$ref" {
						to, isText := value.Value.(ast.String)
						c.remote = c.remote || !isText || !strings.HasPrefix(string(to), "#")
					}
				})
			case ast.String:
				c.remote = c.remote || remoteRef(string(v))
			}
		}
	})
	return c
}

// walk visits everything in a module or a rule. OPA's own visitor leaves out what stands in the brackets of a rule's name, as in
// violation[{"id": "late"}] if ...
func walk(part any, visit func(any)) {
	v := ast.NewGenericVisitor(func(x any) bool { visit(x); return false })
	v.Walk(part)
	ast.WalkRules(part, func(r *ast.Rule) bool {
		v.Walk(r.Head.Reference)
		return false
	})
}

// isTest says whether a file has tests. The agent loads it with the others, so a policy can use a rule of it, and evaluates no
// package for it.
func isTest(file string) bool { return strings.HasSuffix(file, "_test.rego") }

// decisive are the rules of a package that evidence is made of. The evaluator does not look at capital letters.
var decisive = []string{"violation", "title", "description", "remarks", "skip_reason", "labels"}

// source is a bundle's, compiled as one.
type source struct {
	compiler *ast.Compiler
	rules    map[string][]*ast.Rule            // by file
	files    map[*ast.Rule]string              // where a rule is
	calls    map[*ast.Rule]map[string][]Denied // of a rule, with its else
}

// read compiles the modules. An error is one of the source, which stops an evaluation as well.
func read(modules map[string]*ast.Module) (*source, error) {
	c := ast.NewCompiler().WithCapabilities(ast.CapabilitiesForThisVersion())
	if c.Compile(modules); c.Failed() {
		return nil, c.Errors
	}
	s := &source{compiler: c, rules: map[string][]*ast.Rule{}, files: map[*ast.Rule]string{}, calls: map[*ast.Rule]map[string][]Denied{}}
	// The compiler takes the calls apart, so they are read in the source, which has the same rules in the same order.
	for name, m := range modules {
		s.rules[name] = c.Modules[name].Rules
		for i, rule := range m.Rules {
			compiled := s.rules[name][i]
			s.calls[compiled] = look(name, rule).others
			for r := compiled; r != nil; r = r.Else {
				s.files[r] = name
			}
		}
	}
	return s, nil
}

// follow visits rules, and all that they use.
func (s *source) follow(rules []*ast.Rule, visit func(*ast.Rule)) {
	seen, rules := map[*ast.Rule]bool{}, slices.Clone(rules)
	for len(rules) > 0 {
		r := rules[len(rules)-1]
		if rules = rules[:len(rules)-1]; seen[r] {
			continue
		}
		seen[r] = true
		visit(r)
		for next := range s.compiler.Graph.Dependencies(r) {
			rules = append(rules, next.(*ast.Rule))
		}
		if r.Else != nil {
			rules = append(rules, r.Else)
		}
	}
}

// named says whether a rule gives a value of a package one of the names, or can do so.
func named(r *ast.Rule, path ast.Ref, names ...string) bool {
	ref := r.Ref()
	if len(ref) <= len(path) {
		return true
	}
	text, isText := ref[len(path)].Value.(ast.String)
	return !isText || slices.ContainsFunc(names, func(name string) bool { return strings.EqualFold(name, string(text)) })
}

// of gives the rules of a package that its outcome can come from. A function runs when something calls it, and so does what is in
// a file with tests, unless evidence is made of it.
func (s *source) of(path ast.Ref) []*ast.Rule {
	return slices.DeleteFunc(s.compiler.GetRulesDynamicWithOpts(path, ast.RulesOptions{}), func(r *ast.Rule) bool {
		return len(r.Head.Args) > 0 || isTest(s.files[r]) && !named(r, path, decisive...)
	})
}

// reached gives the first call of each kind that rules come to.
func (s *source) reached(rules []*ast.Rule) map[string]*Denied {
	out := map[string]*Denied{}
	s.follow(rules, func(r *ast.Rule) {
		for kind, list := range s.calls[r] {
			for _, d := range list {
				if before := out[kind]; before == nil || cmp.Or(strings.Compare(d.File, before.File), d.Row-before.Row) < 0 {
					out[kind] = &d
				}
			}
		}
	})
	return out
}

// policies says of each package that is evaluated what it comes to, through the rules of its own and all that those use, also in
// other packages.
func (s *source) policies(modules map[string]*ast.Module) map[string]Policy {
	out := map[string]Policy{}
	for file, m := range modules {
		if isTest(file) {
			continue
		}
		name, path := packageName(m), m.Package.Path
		p, known := out[name]
		if !known {
			rules := s.of(path)
			byTime := func(name string) *Denied {
				some := s.reached(slices.DeleteFunc(slices.Clone(rules), func(r *ast.Rule) bool { return !named(r, path, name) }))
				return cmp.Or(some[now], some[clock], some[chance])
			}
			all := s.reached(rules)
			p = Policy{Chance: all[chance], Clock: all[clock], Zone: all[zone], Skip: byTime("skip_reason"), Labels: byTime("labels")}
		}
		p.Files++
		out[name] = p
	}
	return out
}

// tests gives the files with tests that the rest needs. The others are left out: nobody evaluates them, and one that names a
// builtin which the sandbox lacks would stop everything.
func (s *source) tests(modules map[string]*ast.Module) []string {
	var rules []*ast.Rule
	for file, m := range modules {
		if !isTest(file) {
			rules = append(append(rules, s.rules[file]...), s.of(m.Package.Path)...)
		}
	}
	needed := map[string]bool{}
	for more := true; more; {
		more = false
		s.follow(rules, func(r *ast.Rule) {
			if file := s.files[r]; isTest(file) && !needed[file] { // with a file come all of its rules, and what they use
				needed[file], more = true, true
				rules = append(rules, s.rules[file]...)
			}
		})
	}
	return slices.Sorted(maps.Keys(needed))
}

func packageName(m *ast.Module) string { return strings.TrimPrefix(m.Package.Path.String(), "data.") }

// isLiteral says whether a term is what it looks like, and names nothing.
func isLiteral(t *ast.Term) bool {
	literal := true
	ast.WalkTerms(t, func(t *ast.Term) bool {
		switch t.Value.(type) {
		case ast.Null, ast.Boolean, ast.Number, ast.String, *ast.Array, ast.Object, ast.Set:
		default:
			literal = false
		}
		return !literal
	})
	return literal
}

// hasOption says whether the second argument of a call names an option, such as the time for the check of a certificate.
func hasOption(args []*ast.Term, name string) bool {
	if len(args) < 2 {
		return false
	}
	options, ok := args[1].Value.(ast.Object)
	return ok && options.Get(ast.StringTerm(name)) != nil
}

// canBeLocal says whether an argument of a function for times can have the zone Local. It is a number, or a list with a number
// and the name of a zone.
func canBeLocal(t *ast.Term) bool {
	switch v := t.Value.(type) {
	case ast.Number:
		return false
	case *ast.Array:
		if v.Len() < 2 {
			return false
		}
		name, isText := v.Elem(1).Value.(ast.String)
		return !isText || name == localZone
	case ast.Call:
		b := ast.BuiltinMap[v[0].String()]
		return b == nil || canBeList(b.Decl.Result())
	}
	return true
}

func canBeList(t types.Type) bool {
	switch t := t.(type) {
	case types.Any:
		return len(t) == 0 || slices.ContainsFunc(t, canBeList)
	case *types.Array:
		return true
	}
	return false
}

// hasText looks for a text in a value.
func hasText(v any, text string) bool {
	switch v := v.(type) {
	case string:
		return v == text
	case map[string]any:
		for _, one := range v {
			if hasText(one, text) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, func(one any) bool { return hasText(one, text) })
	}
	return false
}

// remoteRef looks for a $ref that leads out of its document, in a value and in the JSON that is a text in it.
func remoteRef(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		for name, one := range v {
			if text, isText := one.(string); name == "$ref" && isText && !strings.HasPrefix(text, "#") || remoteRef(one) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, remoteRef)
	case string:
		if !strings.Contains(v, `"$ref"`) {
			return false
		}
		var inside any
		return json.Unmarshal([]byte(v), &inside) != nil || remoteRef(inside)
	}
	return false
}

// literals are the texts that stand in a module.
func literals(module *ast.Module, into map[string]bool) {
	const longest = 200 // the id of a violation is a name
	walk(module, func(x any) {
		if t, isTerm := x.(*ast.Term); isTerm {
			if text, isText := t.Value.(ast.String); isText && len(text) <= longest {
				into[string(text)] = true
			}
		}
	})
}

// sourceOf finds the ids of the violations of a file: violation[{"id": "late"}] or violation contains {"id": "late"}. When the
// object is put together in the rule, those of the objects in the rule count, and nobody knows whether these are all.
func sourceOf(m *ast.Module) Source {
	out := Source{Package: packageName(m), Violations: []string{}, Risks: []string{}}
	add := func(o ast.Object) bool {
		id := o.Get(ast.StringTerm("id"))
		if id == nil {
			return false
		}
		text, fixed := id.Value.(ast.String)
		if fixed && !slices.Contains(out.Violations, string(text)) {
			out.Violations = append(out.Violations, string(text))
		}
		return fixed
	}
	for _, r := range m.Rules {
		ref, key := r.Head.Ref(), r.Head.Key // of violation contains {...}
		if len(ref) > 0 && ref[0].Equal(ast.VarTerm("risk_templates")) {
			ids, every := risksOf(r)
			out.Risks, out.AnyRisk = append(out.Risks, ids...), out.AnyRisk || every
		}
		if len(ref) == 0 || !ref[0].Equal(ast.VarTerm("violation")) || r.Default {
			continue
		}
		if key == nil && len(ref) > 1 { // of violation[{...}] if, which is no set in this version of Rego
			key = ref[1]
		}
		if key != nil {
			if o, ok := key.Value.(ast.Object); ok {
				out.Open = !add(o) || out.Open
				continue
			}
		}
		out.Open = true
		ast.WalkTerms(r, func(t *ast.Term) bool {
			if o, ok := t.Value.(ast.Object); ok {
				add(o)
			}
			return false
		})
	}
	slices.Sort(out.Violations)
	slices.Sort(out.Risks)
	out.Risks = slices.Compact(out.Risks)
	return out
}

// risksOf gives the violation_ids of the templates in a rule risk_templates. every is true when one of them is for every violation,
// as CCF takes a template without ids, and when nobody can read off what it is for.
func risksOf(r *ast.Rule) (ids []string, every bool) {
	if r.Head.Value == nil {
		return nil, true
	}
	list, ok := r.Head.Value.Value.(*ast.Array)
	if !ok {
		return nil, true
	}
	list.Foreach(func(t *ast.Term) {
		var own *ast.Array
		if o, ok := t.Value.(ast.Object); ok {
			if v := o.Get(ast.StringTerm("violation_ids")); v != nil {
				own, _ = v.Value.(*ast.Array)
			}
		}
		if own == nil || own.Len() == 0 {
			every = true
			return
		}
		own.Foreach(func(id *ast.Term) {
			text, fixed := id.Value.(ast.String)
			if !fixed {
				every = true
				return
			}
			ids = append(ids, string(text))
		})
	})
	return ids, every
}
