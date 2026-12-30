package kit

import (
	"encoding/json"
	"io/fs"
	"reflect"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const crateOf = `{ name: depots/south/crates/x, state: STORED, sealed: true, weight: "1", size: { width: 1, height: 1 }, labels: { a: b }, createTime: "2026-01-10T08:00:00Z" }`

func TestStoredMessages(t *testing.T) {
	d := newDepot(t, nil)
	tx := d.world.store.begin(d.loaded.state)
	if got := len(tx.List("crate", "depots/north")); got != 5 {
		t.Errorf("the baseline has %d crates", got)
	}
	err := tx.Put("crate", "depots/north", Object{"name": "depots/north/crates/new", "state": 2, "weight": 9007199254740993, "sealed": false, "create_time": "2026-01-10T08:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := tx.Get("crate", "depots/north/crates/new")
	if want := (Object{"name": "depots/north/crates/new", "state": "MOVING", "weight": "9007199254740993", "sealed": false, "createTime": "2026-01-10T08:00:00Z"}); !reflect.DeepEqual(got, want) {
		t.Errorf("the store has %v", got)
	}
	if err := tx.Put("crate", "depots/north", Object{"name": "short"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := tx.Get("crate", "depots/north/short"); !ok {
		t.Error("a name without its parent is no key below it")
	}
	for want, object := range map[string]Object{
		"colour: is not declared by depot.v1.Crate": {"name": "a", "colour": "secret"},
		"size.width: is no int32":                   {"name": "a", "size": Object{"width": "secret"}},
		"state: is no value of depot.v1.Crate":      {"name": "a", "state": "secret"},
		"name: is a part of the key":                {"sealed": true},
	} {
		if err := tx.Put("crate", "depots/north", object); err == nil || !strings.HasPrefix(err.Error(), want) || strings.Contains(err.Error(), "secret") {
			t.Errorf("got %v, want %s", err, want)
		}
	}
}

// The key of what is no message has its parent's before it, whatever its own field begins with.
func TestKeyBelowAParent(t *testing.T) {
	for whole, want := range map[bool]string{false: "a/a/b", true: "a/b"} {
		if got, _, err := keyOf(contract.Resource{Key: []string{"id"}}, "a", Object{"id": "a/b"}, whole); err != nil || got != want {
			t.Errorf("got %s %v, want %s", got, err, want)
		}
	}
	tx := testStore(t).begin(nil)
	put(t, tx, "org", "", Object{"name": "a"})
	put(t, tx, "repo", "a", Object{"name": "a/b"})
	if _, ok := tx.Get("repo", "a/a/b"); !ok {
		t.Error("the store took the name of what is no message for a whole key")
	}
}

// An id is a text where the message has a text, and also where it has a number of 64 bits.
func TestIDsInMessages(t *testing.T) {
	w, err := openWorld(depotWith(t, map[string]string{"scenarios/test.yaml": scenario("state: { crate: [{ parent: depots/south, object: { name: { $id: a }, weight: { $id: a } } }] }")}))
	if err != nil {
		t.Fatal(err)
	}
	l, err := w.load("test", wire)
	if err != nil {
		t.Fatal(err)
	}
	got := w.store.begin(l.state).List("crate", "depots/south")
	if len(got) != 1 || got[0]["name"] != NodeID("crate", "a") || json.Number(got[0]["weight"].(string)) != number(ID("crate", "a")) {
		t.Errorf("got %v", got)
	}
}

func TestNotesOnWhatIsLeftOut(t *testing.T) {
	folder := depotWith(t, nil)
	for name, tc := range map[string]struct{ state, want string }{
		"all is there":         {"crate: [{ parent: depots/south, object: " + crateOf + " }]", ""},
		"one is not":           {"crate: [{ parent: depots/south, object: " + strings.Replace(crateOf, "sealed: true, ", "", 1) + " }]", "state.crate[0]: without /sealed, which"},
		"inside":               {"crate: [{ parent: depots/south, object: " + strings.Replace(crateOf, ", height: 1", "", 1) + " }]", "state.crate[0]: without /size/height, which"},
		"taken away":           {"crate: [{ key: depots/north/crates/c-1, merge: { sealed: null, labels: null } }, { key: depots/north/crates/c-2, merge: { labels: null, sealed: null } }]", "state.crate[0], state.crate[1]: without /labels, /sealed, which"},
		"removed":              {"crate: [{ key: depots/north/crates/c-1, remove: true }]", ""},
		"one, and one removed": {"crate: [{ key: depots/north/crates/c-1, merge: { sealed: null } }, { key: depots/north/crates/c-2, remove: true }]", "state.crate[0]: without /sealed, which"},
		"has no schema":        {"depot: [{ object: { name: depots/west } }]", ""},
		"optional":             {"crate: [{ key: depots/north/crates/c-1, merge: { fragile: null } }]", ""},
		"a default, called":    {"crate: [{ key: depots/north/crates/c-1, merge: { sealed: false, weight: 0 } }]", ""},
	} {
		notes, err := NotesOnScenario(folder, "test.yaml", []byte(scenario("state: { "+tc.state+" }")))
		if got := strings.Join(notes, "\n"); err != nil || (tc.want == "") != (got == "") || tc.want != "" && !strings.HasPrefix(got, "test.yaml: "+tc.want) {
			t.Errorf("%s: %v, got %s", name, err, got)
		}
	}
	baseline, err := fs.ReadFile(folder, "scenarios/baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	folder = depotWith(t, map[string]string{"scenarios/baseline.yaml": strings.Replace(string(baseline), "        sealed: true\n", "", 1)})
	if notes, err := NotesOnScenario(folder, "test.yaml", []byte(scenario("state: {}"))); err != nil || len(notes) > 0 {
		t.Errorf("a scenario has the notes of the baseline: %v %v", notes, err)
	}
	w, err := openWorld(folder)
	if err != nil {
		t.Fatal(err)
	}
	if l, err := w.load(Baseline, wire); err != nil || len(l.notes) != 1 || !strings.HasPrefix(l.notes[0], "scenarios/baseline.yaml: state.crate[1]: without /sealed, which") {
		t.Errorf("the baseline has %v %v", l, err)
	}
	files := map[string]string{"scenarios/test.yaml": scenario("state: { crate: [{ parent: depots/south, object: { name: x } }] }")}
	if d := newDepot(t, files); d.log.Len() > 0 {
		t.Errorf("the baseline has %s", d.log)
	}
	if d := newDepot(t, files, WithScenario("test")); strings.Count(d.log.String(), "\n") != 1 || !strings.HasPrefix(d.log.String(), "scenarios/test.yaml: state.crate[0]: without /createTime") && !strings.HasPrefix(d.log.String(), "scenarios/test.yaml: state.crate[0]: without /labels") {
		t.Errorf("the start says %s", d.log)
	}
}
