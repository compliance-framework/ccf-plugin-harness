package specs

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// wild makes models that nobody would write: every kind of shape with every trait, and shapes that refer to each
// other in circles.
type wild struct {
	*rand.Rand
	used map[string]bool // the kinds, protocols and traits
}

func (w wild) one(list []string) string { return list[w.IntN(len(list))] }

func (w wild) traits(from []string, most int) map[string]any {
	out := map[string]any{}
	for range w.IntN(most + 1) {
		name := w.one(from)
		w.used[name] = true
		switch bound := func() any { return map[string]any{"min": w.IntN(3), "max": 3 + w.IntN(3)} }; name {
		case core + "length", core + "range":
			out[name] = bound()
		case core + "default":
			out[name] = []any{nil, false, 0, "x"}[w.IntN(4)]
		case core + "error":
			out[name] = w.one([]string{"client", "server"})
		case core + "auth":
			out[name] = []any{"aws.auth#sigv4", core + "httpBearerAuth"}[:w.IntN(3)]
		case core + "http":
			out[name] = map[string]any{"method": "GET", "uri": "/x", "code": 200 + w.IntN(2)}
		case core + "httpError":
			out[name] = 400 + w.IntN(5)
		case core + "paginated":
			out[name] = map[string]any{"inputToken": w.name(), "outputToken": w.name() + "." + w.name()}
		case "aws.iam#iamAction":
			out[name] = map[string]any{"name": w.name(), "requiredActions": []any{w.name()}}
		case "aws.iam#requiredActions":
			out[name] = []any{w.name()}
		case "aws.protocols#awsQueryError":
			out[name] = map[string]any{"code": w.name(), "httpResponseCode": 400 + w.IntN(5)}
		case core + "endpoint":
			out[name] = map[string]any{"hostPrefix": w.name()}
		case "aws.api#service":
			out[name] = map[string]any{"endpointPrefix": w.name(), "sdkId": w.name()}
		case "x.y#unknown", "unknown":
			out[name] = []any{map[string]any{}, w.name(), []any{1.5, w.name()}}[w.IntN(3)]
		default:
			maps.Copy(out, someTrait(name, w.IntN(3)))
		}
	}
	return out
}

// someTrait gives a trait a value of its form, as said does.
func someTrait(name string, n int) map[string]any {
	var out map[string]any
	if err := json.Unmarshal([]byte("{"+said(name, n)+"}"), &out); err != nil {
		panic(name + " has a form that no test knows")
	}
	return out
}

func (w wild) name() string { return fmt.Sprintf("m%d", w.IntN(4)) }

var (
	kindsOfValues = slices.DeleteFunc(slices.Sorted(maps.Keys(smithyKinds)), func(kind string) bool { return slices.Contains([]string{"service", "operation", "resource"}, kind) })
	kindsOfWhole  = []string{"operation", "resource", "service"}
	traitsOfValue = slices.Concat(slices.Sorted(maps.Keys(limits)), keys(ofTheWire, nil), keys(forReaders, nil), []string{"x.y#unknown", "unknown", core + "httpError"})
	traitsOfPart  = append(slices.Clone(traitsOfValue), core+"required", core+"required", core+"default", core+"default")
	traitsOfCall  = slices.Concat(keys(comparedElsewhere, nil), keys(ofTheRequest, nil), []string{core + "documentation", "x.y#unknown"})
	protocols     = []string{"aws.protocols#awsJson1_0", "aws.protocols#awsJson1_1", "aws.protocols#awsQuery", "aws.protocols#awsQueryCompatible", "aws.protocols#ec2Query",
		"aws.protocols#restJson1", "aws.protocols#restXml", "smithy.protocols#rpcv2Cbor"}
	traitsOfService = slices.Concat(protocols, []string{"aws.auth#sigv4", "aws.auth#sigv4a", core + "httpBearerAuth", core + "auth", core + "paginated", core + "xmlNamespace", "aws.api#service", "x.y#unknown"})
)

const shapesOfWild = 8

func (w wild) model() map[string]any {
	id := func() string {
		if w.IntN(6) == 0 {
			return core + w.one(slices.Sorted(maps.Keys(prelude)))
		}
		return fmt.Sprintf("a#T%d", w.IntN(shapesOfWild))
	}
	part := func() map[string]any { return map[string]any{"target": id(), "traits": w.traits(traitsOfPart, 3)} }
	parts := func() map[string]any {
		out := map[string]any{}
		for range w.IntN(4) {
			out[w.name()] = part()
		}
		return out
	}
	shapes := map[string]any{}
	for i := range shapesOfWild {
		kind := w.one(kindsOfValues)
		if i == 0 || w.IntN(3) == 0 {
			kind = "structure"
		}
		w.used[kind] = true
		s := map[string]any{"type": kind, "traits": w.traits(traitsOfValue, 3)}
		for _, key := range smithyKinds[kind] {
			if s[key] = part(); key == "members" {
				s[key] = parts()
			}
		}
		if i > 1 && kind == "structure" && w.IntN(4) == 0 {
			s["mixins"] = []any{map[string]any{"target": "a#Mixin"}}
		}
		shapes[fmt.Sprintf("a#T%d", i)] = s
	}
	shapes["a#Mixin"] = map[string]any{"type": "structure", "members": map[string]any{"mixed": part()}, "traits": map[string]any{core + "mixin": map[string]any{}}}
	shapes["a#Get"] = map[string]any{"type": "operation", "input": map[string]any{"target": "a#T0"}, "output": map[string]any{"target": id()},
		"errors": []any{map[string]any{"target": id()}}, "traits": w.traits(traitsOfCall, 4)}
	shapes["a#R"] = map[string]any{"type": "resource", "read": map[string]any{"target": "a#Get"}}
	shapes["a#S"] = map[string]any{"type": "service", "version": "1", "resources": []any{map[string]any{"target": "a#R"}},
		"errors": []any{map[string]any{"target": id()}}, "traits": w.traits(traitsOfService, 4)}
	for _, kind := range kindsOfWhole {
		w.used[kind] = true
	}
	return map[string]any{"smithy": "2.0", "shapes": shapes}
}

func text(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// checkWild compares a model with itself, with itself under other names, and with itself after one change.
func checkWild(t *testing.T, seed uint64, used map[string]bool) {
	t.Helper()
	w := wild{rand.New(rand.NewPCG(seed, 2)), used}
	doc := w.model()
	one := text(t, doc)
	changed := func(from, to []byte) bool {
		d, err := Diff(Version{Data: from}, Version{Data: to}, scoped("Get"))
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		// There is one operation, so a comparison without a scope has the same to say.
		all, err := Diff(Version{Data: from}, Version{Data: append(slices.Clone(to), ' ')}, nil)
		if err != nil || !slices.Equal(all.Unscoped, d.Scoped) || all.Changed != d.Changed {
			t.Fatalf("seed %d: without a scope: %v, %+v, and with one %+v", seed, err, all, d)
		}
		return d.Changed
	}
	if changed(one, one) {
		t.Errorf("seed %d: a model differs from itself", seed)
	}
	// Errors, and the documents of restXml, are called by the names of their shapes.
	if !strings.Contains(string(one), "restXml") {
		other := string(one)
		errs := string(text(t, map[string]any{"a": object(object(doc["shapes"])["a#Get"])["errors"], "b": object(object(doc["shapes"])["a#S"])["errors"]}))
		for i := range shapesOfWild {
			if name := fmt.Sprintf(`"a#T%d"`, i); !strings.Contains(errs, name) {
				other = strings.ReplaceAll(other, name, fmt.Sprintf(`"b#Other%d"`, i))
			}
		}
		if changed(one, []byte(other)) {
			t.Errorf("seed %d: the names of shapes count", seed)
		}
	}
	// Whatever says how a value is written, at any member that the operation reaches.
	reached := reachedMembers(doc)
	if len(reached) == 0 {
		return
	}
	member := reached[w.IntN(len(reached))]
	member["traits"] = maps.Clone(object(member["traits"]))
	maps.Copy(object(member["traits"]), someTrait(w.one(keys(ofTheWire, nil)), 99))
	other := text(t, doc)
	if !changed(one, other) || !changed(other, one) {
		t.Errorf("seed %d: a change of a member is not seen", seed)
	}
}

// reachedMembers walks from the operation to every member, without the code that is tested. A trait of an enum's value is
// none of the wire.
func reachedMembers(doc map[string]any) []map[string]any {
	shapes := object(doc["shapes"])
	var out []map[string]any
	seen, todo := map[string]bool{}, []string{"a#Get", "a#S"}
	for len(todo) > 0 {
		id := todo[0]
		todo = todo[1:]
		s := object(shapes[id])
		if seen[id] || s == nil {
			continue
		}
		seen[id] = true
		for _, key := range []string{"input", "output"} {
			if to, ok := object(s[key])["target"].(string); ok {
				todo = append(todo, to)
			}
		}
		if list, ok := s["errors"].([]any); ok {
			todo = append(todo, object(list[0])["target"].(string))
		}
		if s["mixins"] != nil {
			todo = append(todo, "a#Mixin")
		}
		if strings.HasSuffix(strings.ToLower(fmt.Sprint(s["type"])), "enum") {
			continue
		}
		members := parts(s)
		for _, name := range slices.Sorted(maps.Keys(members)) {
			out = append(out, members[name])
			todo = append(todo, fmt.Sprint(members[name]["target"]))
		}
	}
	return out
}

func TestAModelDoesNotDifferFromItself(t *testing.T) {
	used := map[string]bool{}
	for seed := range uint64(1000) {
		checkWild(t, seed, used)
	}
	// Whatever the comparison knows has been in one of them.
	for _, name := range slices.Concat(slices.Collect(maps.Keys(smithyKinds)), traitsOfPart, traitsOfCall, traitsOfService) {
		if !used[name] {
			t.Errorf("no model has %s", name)
		}
	}
}

func FuzzDiffOfModels(f *testing.F) {
	f.Add(uint64(1000))
	f.Fuzz(func(t *testing.T, seed uint64) {
		done := make(chan struct{})
		go func() { defer close(done); checkWild(t, seed, map[string]bool{}) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("seed %d does not end", seed)
		}
	})
}

// Structures that all refer to each other have more ways through them than anybody can walk.
func TestDiffOfATangleOfShapes(t *testing.T) {
	tangle := func(kind string) string {
		b := `"a#T": {"type": "structure", "members": {"m": {"target": "a#T0"}}}, "a#Leaf": {"type": "` + kind + `"}`
		for i := range 60 {
			b += fmt.Sprintf(`, "a#T%d": {"type": "structure", "members": {"leaf": {"target": "a#Leaf", "traits": {"smithy.api#httpQuery": "%d"}}`, i, i)
			for j := range 60 {
				b += fmt.Sprintf(`, "f%d": {"target": "a#T%d"}`, j, j)
			}
			b += "}}"
		}
		return b
	}
	start := time.Now()
	if got := shapesDiff(t, tangle("string"), tangle("blob"), asked); got != "param-changed input/m/leaf true" || time.Since(start) > 30*time.Second {
		t.Errorf("got %s after %v", got, time.Since(start))
	}
}
