package kit

import (
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
)

func writesOf(t *testing.T, state string) []Write {
	t.Helper()
	return writesIn(t, refemu.Contract, state)
}

func writesIn(t *testing.T, folder fs.FS, state string) []Write {
	t.Helper()
	f, err := OpenFootprints(folder)
	if err != nil {
		t.Fatal(err)
	}
	list, err := f.Writes("test.yaml", []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: test, description: A test }\nextends: baseline\nstate:\n"+state), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestWritesThatConflict(t *testing.T) {
	const (
		org    = "  organization:\n    - { key: example-org, merge: { %s } }\n"
		entry  = "  %s:\n    - { key: %s, %s }\n"
		member = "  member:\n    - { parent: example-org, object: { login: m, role: %s, id: 1, node_id: a, gravatar_id: '', type: User, site_admin: false, avatar_url: 'https://a.example', html_url: 'https://a.example', url: 'https://a.example', followers_url: 'https://a.example', following_url: a, gists_url: a, starred_url: a, subscriptions_url: 'https://a.example', organizations_url: 'https://a.example', repos_url: 'https://a.example', events_url: a, received_events_url: 'https://a.example' } }\n"
	)
	f := func(format string, args ...string) string {
		for _, a := range args {
			format = strings.Replace(format, "%s", a, 1)
		}
		return format
	}
	for name, c := range map[string]struct {
		a, b string
		want bool
	}{
		"another value of a field":     {f(org, "two_factor_requirement_enabled: true"), f(org, "two_factor_requirement_enabled: false"), true},
		"the same value of a field":    {f(org, "two_factor_requirement_enabled: true"), f(org, "two_factor_requirement_enabled: true"), false},
		"two fields of an object":      {f(org, "two_factor_requirement_enabled: true"), f(org, "default_repository_permission: write"), false},
		"a field and its absence":      {f(org, "default_repository_permission: read"), f(org, "default_repository_permission: null"), true},
		"two objects":                  {f(entry, "team", "example-org/team-1", "merge: { name: a }"), f(entry, "team", "example-org/team-2", "merge: { name: b }"), false},
		"an object that is gone":       {f(entry, "team", "example-org/team-1", "merge: { name: a }"), f(entry, "team", "example-org/team-1", "remove: true"), true},
		"gone twice":                   {f(entry, "team", "example-org/team-1", "remove: true"), f(entry, "team", "example-org/team-1", "remove: true"), true},
		"gone with its parent":         {f(entry, "organization", "example-org", "remove: true"), f(entry, "team", "example-org/team-1", "merge: { name: a }"), true},
		"new under a parent that goes": {f(entry, "organization", "example-org", "remove: true"), f(member, "admin"), true},
		"another parent goes":          {f(entry, "organization", "other-org", "remove: true"), f(member, "admin"), false},
		"the same new object":          {f(member, "admin"), f(member, "admin"), false},
		"another new object":           {f(member, "admin"), f(member, "member"), true},
		"times counted from now":       {f(org, "updated_at: { $ago: 720h }"), f(org, "updated_at: { $ago: 720h }"), false},
		"a name that begins alike":     {f(org, "secret_scanning_push_protection_custom_link: 'a'"), f(org, "secret_scanning_push_protection_custom_link_enabled: true"), false},
		"a field inside another":       {f(org, "plan: { name: a, space: 1, private_repos: 1 }"), f(org, "plan: { name: b, space: 1, private_repos: 1 }"), true},
	} {
		t.Run(name, func(t *testing.T) {
			got := false
			for _, a := range writesOf(t, c.a) {
				for _, b := range writesOf(t, c.b) {
					if a.Conflicts(b) != b.Conflicts(a) {
						t.Errorf("%v and %v conflict in one direction only", a, b)
					}
					got = got || a.Conflicts(b)
				}
			}
			if got != c.want {
				t.Errorf("conflict is %v", got)
			}
		})
	}
}

// A merge with {} makes sure that there is an object, and takes nothing out of it.
func TestWhatConflictsWithAnEmptyMerge(t *testing.T) {
	entry := func(labels string) []Write {
		return writesIn(t, refgrpc.Contract, "  crate:\n    - { key: depots/north/crates/c-1, merge: { labels: "+labels+" } }\n")
	}
	for other, want := range map[string]bool{"{ a: b }": false, "{ owner: null }": false, "{}": false, "null": true} {
		a, b := entry("{}")[0], entry(other)[0]
		if a.Conflicts(b) != want || b.Conflicts(a) != want {
			t.Errorf("%s: conflicts %v and %v", other, a.Conflicts(b), b.Conflicts(a))
		}
	}
	const both = "  crate:\n    - { key: depots/north/crates/c-1, merge: { labels: { a: c } } }\n    - { key: depots/north/crates/c-1, merge: { labels: {} } }\n"
	if list := writesIn(t, refgrpc.Contract, both); len(list) != 2 || list[0].Value != "c" {
		t.Errorf("the entry before it is lost: %+v", list)
	}
}

func TestTheLaterEntryCounts(t *testing.T) {
	list := writesOf(t, "  organization:\n    - { key: example-org, merge: { name: a } }\n    - { key: example-org, merge: { name: b } }\n  team:\n    - { key: example-org/team-1, merge: { name: a } }\n    - { key: example-org/team-1, remove: true }\n")
	if len(list) != 2 || list[0].Value != "b" || !list[1].Gone || list[1].Pointer != "" {
		t.Errorf("%+v", list)
	}
}

func TestWritesRefusesWhatDoesNotApply(t *testing.T) {
	f, err := OpenFootprints(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	const head = "apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: test, description: A test }\nextends: baseline\nstate:\n"
	for _, state := range []string{"  organization:\n    - { key: nobody, remove: true }\n", "  nothing:\n    - { key: a, remove: true }\n"} {
		if _, err := f.Writes("test.yaml", []byte(head+state), time.Now()); err == nil || !strings.HasPrefix(err.Error(), "test.yaml: ") {
			t.Errorf("%s: %v", state, err)
		}
	}
}

func TestWhatIsWrittenHolds(t *testing.T) {
	const state = "  organization:\n    - { key: example-org, merge: { name: a, default_repository_permission: null, updated_at: { $ago: 720h } } }\n    - { key: other-org, remove: true }\n  team:\n    - { key: example-org/team-1, remove: true }\n"
	s, err := New(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.admin())
	defer srv.Close()
	read := func() map[string]map[string]Object {
		t.Helper()
		resp, err := http.Get(srv.URL + "/_emu/state")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out map[string]map[string]Object
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	list := writesOf(t, state)
	for _, w := range list {
		if w.Holds(read()) {
			t.Errorf("%+v holds before", w)
		}
	}
	resp, err := http.Post(srv.URL+"/_emu/seed", "application/yaml", strings.NewReader("apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: test, description: A test }\nextends: baseline\nstate:\n"+state))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	for _, w := range list {
		if !w.Holds(read()) {
			t.Errorf("%+v does not hold afterwards", w)
		}
	}
}

// The store keeps an object of a message as its view has it: another name of a field, the name of an enum, a number of 64 bits
// as text. A scenario can write either, and what it wrote holds afterwards. A merge with {} leaves what is there.
func TestWhatIsWrittenHoldsInAMessage(t *testing.T) {
	const head = "apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: test, description: A test }\nextends: baseline\nstate:\n  crate:\n    - "
	const labelled = head + "{ key: depots/north/crates/c-1, merge: { labels: { a: b } } }\n"
	for name, entry := range map[string]string{
		"a number of 64 bits":         "{ key: depots/north/crates/c-1, merge: { weight: 77 } }",
		"one that is text":            "{ key: depots/north/crates/c-1, merge: { weight: '77' } }",
		"an enum by its number":       "{ key: depots/north/crates/c-1, merge: { state: 2 } }",
		"an enum by its name":         "{ key: depots/north/crates/c-1, merge: { state: MOVING } }",
		"the default of an enum":      "{ key: depots/north/crates/c-1, merge: { state: 0 } }",
		"a map that is empty":         "{ key: depots/north/crates/c-1, merge: { labels: {} } }",
		"an entry of a map":           "{ key: depots/north/crates/c-1, merge: { labels: { x: y } } }",
		"an entry that goes":          "{ key: depots/north/crates/c-1, merge: { labels: { a: null } } }",
		"a message":                   "{ key: depots/north/crates/c-1, merge: { size: { width: 3, height: 0 } } }",
		"a message that is empty":     "{ key: depots/north/crates/c-1, merge: { size: {} } }",
		"a field that goes":           "{ key: depots/north/crates/c-1, merge: { labels: null } }",
		"the other name of a field":   "{ parent: depots/north, object: { name: depots/north/crates/new } }\n    - { key: depots/north/crates/new, merge: { create_time: '2024-02-03T04:05:06Z' } }",
		"an object, by other names":   "{ parent: depots/north, object: { name: depots/north/crates/new, state: 2, weight: 77, labels: {}, create_time: '2024-02-03T04:05:06Z', size: { width: 1 } } }",
		"changed after it was made":   "{ parent: depots/north, object: { name: depots/north/crates/new, state: 1 } }\n    - { key: depots/north/crates/new, merge: { state: 2 } }",
		"gone, and there again":       "{ key: depots/north/crates/c-1, merge: { labels: null } }\n    - { key: depots/north/crates/c-1, merge: { labels: { a: c } } }",
		"an entry, and then nothing":  "{ key: depots/north/crates/c-1, merge: { labels: { a: c } } }\n    - { key: depots/north/crates/c-1, merge: { labels: {} } }",
		"an object with its defaults": "{ parent: depots/north, object: { name: depots/north/crates/new, state: 0, weight: 0, labels: { a: b } } }",
	} {
		t.Run(name, func(t *testing.T) {
			f, err := OpenFootprints(refgrpc.Contract)
			if err != nil {
				t.Fatal(err)
			}
			list, err := f.Writes("test.yaml", []byte(head+entry+"\n"), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			d := newDepot(t, nil)
			seed(t, d.Server, labelled)
			seed(t, d.Server, head+entry+"\n")
			var state map[string]map[string]Object
			if err := json.Unmarshal(send(t, d.admin(), "GET /_emu/state", "").Body.Bytes(), &state); err != nil {
				t.Fatal(err)
			}
			if len(list) == 0 {
				t.Error("nothing is written")
			}
			for _, w := range list {
				if !w.Holds(state) {
					t.Errorf("%+v does not hold in %v", w, state[w.Resource][w.Key])
				}
				if w.Gone != strings.HasSuffix(name, " that goes") {
					t.Errorf("%+v: gone is %v", w, w.Gone)
				}
				// It does not hold in just anything.
				if w.Holds(map[string]map[string]Object{w.Resource: {w.Key: {}}}) != (w.Gone && w.Pointer != "") {
					t.Errorf("%+v: holds in an object that has nothing", w)
				}
			}
		})
	}
}

func seed(t *testing.T, s *Server, scenario string) {
	t.Helper()
	if w := send(t, s.admin(), "POST /_emu/seed", scenario); w.Code != http.StatusOK {
		t.Fatal(w.Body)
	}
}
