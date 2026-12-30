package kit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

var wire = time.Date(2026, 6, 1, 10, 30, 0, 0, time.UTC)

// contractWith is the reference contract with more files, or others.
func contractWith(t *testing.T, files map[string]string) fs.FS {
	t.Helper()
	out := fstest.MapFS{}
	err := fs.WalkDir(refemu.Contract, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(refemu.Contract, name)
		out[name] = &fstest.MapFile{Data: data}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range files {
		out[name] = &fstest.MapFile{Data: []byte(text)}
	}
	return out
}

func scenario(body string) string {
	return "apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: test, description: a test }\nextends: baseline\n" + body
}

func number(id int64) json.Number { return json.Number(strconv.FormatInt(id, 10)) }

func load(t *testing.T, name, text string) (*world, *loaded) {
	t.Helper()
	w, err := openWorld(contractWith(t, map[string]string{"scenarios/" + name + ".yaml": text}))
	if err != nil {
		t.Fatal(err)
	}
	l, err := w.load(name, wire)
	if err != nil {
		t.Fatal(err)
	}
	return w, l
}

// A file is parsed once. What became of the objects of one load is not in the next, and a new content is read.
func TestLoadAScenarioAgain(t *testing.T) {
	body := scenario("state:\n  organization:\n    - { key: example-org, merge: { plan: { name: free, space: 1, private_repos: 2 } } }\nauth: [{ token: limited, permissions: { members: none } }]\n")
	fsys := contractWith(t, map[string]string{"scenarios/test.yaml": body}).(fstest.MapFS)
	w, err := openWorld(fsys)
	if err != nil {
		t.Fatal(err)
	}
	look := func() (l *loaded, org Object, objects string) {
		t.Helper()
		l, err := w.load("test", wire)
		if err != nil {
			t.Fatal(err)
		}
		tx, all := w.store.begin(l.state), []any{l.actors}
		for _, r := range w.folder.Config.Resources {
			all = append(all, tx.List(r.Name, ""))
		}
		data, err := json.Marshal(all)
		if err != nil {
			t.Fatal(err)
		}
		org = tx.state["organization"].entries["example-org"].object
		return l, org, string(data)
	}
	l, org, before := look()
	parsed := w.read["scenarios/test.yaml"].scenario
	org["login"], l.actors[0].Permissions["members"] = "changed", "admin"
	org["plan"].(map[string]any)["name"] = "changed"
	if _, _, after := look(); after != before {
		t.Errorf("got\n%s\nand before\n%s", after, before)
	}
	if w.read["scenarios/test.yaml"].scenario != parsed {
		t.Error("a file that is the same was parsed again")
	}
	fsys["scenarios/test.yaml"] = &fstest.MapFile{Data: []byte(strings.Replace(body, "name: free", "name: team", 1))}
	if _, org, _ := look(); org["plan"].(map[string]any)["name"] != "team" {
		t.Errorf("a file that changed was not read: %v", org["plan"])
	}
}

func TestLoadAScenario(t *testing.T) {
	w, l := load(t, "test", scenario(`
state:
  organization:
    - { key: example-org, merge: { two_factor_requirement_enabled: false, name: null, plan: { name: free, space: 1, private_repos: 2 }, updated_at: { $ago: 720h } } }
  member:
    - { key: example-org/owner-2, remove: true }
    - { key: example-org/owner-1, merge: { role: member } }
faults: [{ kind: server-error, op: orgs/get, times: 1, status: 503 }]
auth: [{ token: limited, permissions: { members: none } }]
`))
	tx := w.store.begin(l.state)
	org, _ := tx.Get("organization", "example-org")
	if org["two_factor_requirement_enabled"] != false || org["name"] != nil || org["updated_at"] != "2026-05-02T10:00:00Z" {
		t.Errorf("the organization is %v", org)
	}
	if org["id"] != number(ID("organization", "example-org")) || org["node_id"] != NodeID("organization", "example-org") {
		t.Errorf("the ids are %v and %v", org["id"], org["node_id"])
	}
	if team, _ := tx.Get("team", "example-org/team-1"); team["organization_id"] != org["id"] || team["id"] != number(ID("team", "team-1")) {
		t.Errorf("the team has the ids %v and %v", team["id"], team["organization_id"])
	}
	var members []string
	for _, m := range tx.List("member", "example-org") {
		members = append(members, m["login"].(string)+" "+m["role"].(string))
	}
	if got := strings.Join(members, ", "); got != "owner-1 member, owner-3 admin, member-1 member" {
		t.Errorf("the members are %s", got)
	}
	if !l.clock.Equal(time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)) || len(l.faults) != 1 || len(l.actors) != 1 {
		t.Errorf("clock %v, faults %v, actors %v", l.clock, l.faults, l.actors)
	}
}

func TestTheSameScenarioGivesTheSameState(t *testing.T) {
	var states [2]string
	for i := range states {
		_, l := load(t, "test", scenario("state: {}"))
		all := map[string]any{}
		for name, c := range l.state {
			var objects []any
			for _, key := range c.keys {
				objects = append(objects, key, c.entries[key].object)
			}
			all[name] = objects
		}
		data, err := json.Marshal(all)
		if err != nil {
			t.Fatal(err)
		}
		states[i] = string(data)
	}
	if states[0] != states[1] || len(states[0]) < 1000 {
		t.Error("two loads differ")
	}
}

// team has what a team needs beside its slug.
const team = `name: T, id: { $id: t }, node_id: { $id: t }, description: d, privacy: closed, notification_setting: notifications_enabled, permission: pull, type: organization,
 organization_id: 1, parent: null, url: "https://api.github.com/t", html_url: "https://github.com/orgs/t", members_url: "https://api.github.com/t{/m}", repositories_url: "https://api.github.com/r"`

func TestCheckScenario(t *testing.T) {
	contract := contractWith(t, nil)
	for name, tc := range map[string]struct{ body, at string }{ // at starts the error; empty: it applies
		"nothing":                {"state: {}", ""},
		"a change":               {"state: { organization: [{ key: example-org, merge: { name: x } }] }", ""},
		"a copy with a key":      {"state: { team: [{ key: example-org/team-1, remove: true }] }", ""},
		"an unknown resource":    {"state: { user: [{ key: a, remove: true }] }", "state.user: there is no such resource"},
		"an unknown object":      {"state: { organization: [{ key: other, merge: { name: x } }] }", "state.organization[0]: there is no organization other"},
		"an unknown removal":     {"state: { team: [{ key: example-org/team-1, remove: true }, { key: example-org/team-1, remove: true }] }", "state.team[1]: there is no team"},
		"a field that is wrong":  {"state: { organization: [{ key: example-org, merge: { public_repos: many } }] }", "state.organization[0].public_repos: type"},
		"a field that is new":    {"state: { organization: [{ key: example-org, merge: { two_factor: false } }] }", "state.organization[0].two_factor: is not declared"},
		"a field that is needed": {"state: { organization: [{ key: example-org, merge: { login: null } }] }", "state.organization[0].login: required"},
		"a null that is allowed": {"state: { team: [{ key: example-org/team-1, merge: { description: null } }] }", "state.team[0].description: required, and a null in merge takes a field away. To have the null itself, write the whole object"},
		"another key":            {"state: { organization: [{ key: example-org, merge: { login: x } }] }", "state.organization[0]: a merge cannot change the key"},
		"no parent":              {"state: { member: [{ parent: other, object: { login: x } }] }", "state.member[0]"},
		"repeats of one key":     {"state: { team: [{ parent: example-org, repeat: 3, object: { slug: same, " + team + " } }] }", "state.team[0]: two repeats have the key example-org/same; use {{n}} in it"},
		"repeats of their own":   {"state: { team: [{ key: \"example-org/x-{{n}}\", parent: example-org, repeat: 3, object: { slug: \"x-{{n}}\", " + team + " } }] }", ""},
		"the wrong key":          {"state: { team: [{ key: example-org/y, parent: example-org, object: { slug: x, " + team + " } }] }", "state.team[0]: the object does not have the key"},
	} {
		err := CheckScenario(contract, "test.yaml", []byte(scenario(tc.body)))
		if name == "a field that is needed" && err != nil && strings.Contains(err.Error(), "null") { // it cannot be null
			t.Errorf("%s: got %v", name, err)
		}
		if tc.at == "" && err != nil || tc.at != "" && (err == nil || !strings.HasPrefix(err.Error(), "test.yaml: "+tc.at)) {
			t.Errorf("%s: got %v, want %q", name, err, tc.at)
		}
	}
}

// A check can name a credential. It has to be one of the scenario or of the baseline, and of a kind that can sign in.
func TestTheCredentialOfACheck(t *testing.T) {
	const own = "auth: [{ token: limited, permissions: { members: none } }]\nstate: {}\n"
	check := func(as string) string { return "check: { id: x, outcome: pass, subject: { a: b }" + as + " }\n" }
	baseline, err := os.ReadFile("../internal/refemu/scenarios/baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	withOne := map[string]string{"scenarios/baseline.yaml": strings.Replace(string(baseline), "\nstate:", "\nauth: [{ token: reader, permissions: { members: read } }]\nstate:", 1)}
	for name, tc := range map[string]struct {
		changed     map[string]string
		body        string
		error, note string
	}{
		"its own":                              {nil, own + check(", as: limited"), "", ""},
		"that of the baseline":                 {withOne, "state: {}\n" + check(", as: reader"), "", ""},
		"another":                              {withOne, own + check(", as: other"), "test.yaml: check.as: auth has no credential other: there is reader, limited", ""},
		"none":                                 {nil, "state: {}\n" + check(", as: other"), "test.yaml: check.as: auth has no credential other: there is none", ""},
		"nobody names it":                      {nil, own + check(""), "", "test.yaml: auth has the credential limited, and nothing says that the plugin signs in with it"},
		"of the baseline, and nobody names it": {withOne, "state: {}\n" + check(""), "", ""},
		"without a check":                      {nil, own, "", ""},
	} {
		notes, err := NotesOnScenario(contractWith(t, tc.changed), "test.yaml", []byte(scenario(tc.body)))
		if got := fmt.Sprint(err); (err != nil || tc.error != "") && got != tc.error {
			t.Errorf("%s: got %v, want %q", name, err, tc.error)
		}
		if (len(notes) > 0) != (tc.note != "") || tc.note != "" && !strings.HasPrefix(notes[0], tc.note) {
			t.Errorf("%s: got the notes %q, want %q", name, notes, tc.note)
		}
	}
}

func TestLoadRefuses(t *testing.T) {
	w, err := openWorld(contractWith(t, map[string]string{"scenarios/baseline.yaml": scenario("state: {}")}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.load("baseline", wire); err == nil || !strings.Contains(err.Error(), "the baseline extends nothing") {
		t.Errorf("a baseline that extends itself gives %v", err)
	}
	if _, err := w.load("none", wire); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("got %v", err)
	}
	if _, err := w.load("../scope", wire); err == nil {
		t.Error("a name leaves the folder")
	}
}

func TestMerge(t *testing.T) { // the examples of RFC 7386 that an object can meet
	for _, tc := range [][3]string{
		{`{"a":"b"}`, `{"a":"c"}`, `{"a":"c"}`},
		{`{"a":"b","b":"c"}`, `{"a":null}`, `{"b":"c"}`},
		{`{"a":["b"]}`, `{"a":"c"}`, `{"a":"c"}`},
		{`{"a":{"b":"c"}}`, `{"a":{"b":"d","c":null}}`, `{"a":{"b":"d"}}`},
		{`{"a":[{"b":"c"}]}`, `{"a":[1]}`, `{"a":[1]}`},
		{`{"a":"foo"}`, `{"a":{"bb":{"ccc":null}}}`, `{"a":{"bb":{}}}`},
	} {
		var v [3]any
		for i, text := range tc {
			if err := json.Unmarshal([]byte(text), &v[i]); err != nil {
				t.Fatal(err)
			}
		}
		if got := merge(v[0], v[1]); !reflect.DeepEqual(got, v[2]) {
			t.Errorf("%s with %s gives %v", tc[0], tc[1], got)
		}
	}
}

func TestCheckContract(t *testing.T) {
	if err := CheckContract(contractWith(t, nil)); err != nil {
		t.Error(err)
	}
	for want, files := range map[string]map[string]string{
		"scenarios/baseline.yaml": {"scenarios/baseline.yaml": scenario("state: { nothing: [] }")}, "scope.json": {"scope.json": "{}"},
	} {
		if err := CheckContract(contractWith(t, files)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want something about %s", err, want)
		}
	}
}
