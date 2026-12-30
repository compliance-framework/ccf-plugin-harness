package kit

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// words is a specification with one schema, "word", that wants a text in name and knows nothing else but
// size and parts.
type words struct{}

func (words) HasSchema(ref string) bool { return ref == "word" }

func (words) CheckObject(_ string, o map[string]any, own []string) []codec.Finding {
	if _, ok := o["name"].(string); !ok {
		return []codec.Finding{{At: "/name", Rule: "type"}}
	}
	for name := range o {
		if name != "name" && name != "size" && name != "parts" && (len(own) == 0 || own[0] != name) {
			return []codec.Finding{{At: "/" + name, Rule: "is not declared"}}
		}
	}
	return nil
}

func (words) IsText(string, []string) bool { return false }

func testStore(t *testing.T) *store {
	t.Helper()
	s, err := newStore([]contract.Resource{
		{Name: "org", Schema: "word", Key: []string{"name"}},
		{Name: "repo", Schema: "word", Key: []string{"name"}, Parent: "org", Own: []string{"secret"}},
		{Name: "file", Schema: "word", Key: []string{"name", "size"}, Parent: "repo"},
	}, []schemas{words{}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func put(t *testing.T, tx *Tx, resource, parent string, o Object) {
	t.Helper()
	if err := tx.Put(resource, parent, o); err != nil {
		t.Fatal(err)
	}
}

func filled(t *testing.T) *Tx {
	t.Helper()
	tx := testStore(t).begin(nil)
	put(t, tx, "org", "", Object{"name": "a"})
	put(t, tx, "org", "", Object{"name": "b"})
	put(t, tx, "repo", "a", Object{"name": "z", "secret": 1})
	put(t, tx, "repo", "a", Object{"name": "y"})
	put(t, tx, "repo", "b", Object{"name": "z"})
	put(t, tx, "file", "a/z", Object{"name": "x/y", "size": 3})
	return tx
}

func names(list []Object) string {
	var out []string
	for _, o := range list {
		out = append(out, o["name"].(string))
	}
	return strings.Join(out, " ")
}

func TestStore(t *testing.T) {
	tx := filled(t)
	for parent, want := range map[string]string{"": "z y z", "a": "z y", "b": "z", "c": ""} {
		if got := names(tx.List("repo", parent)); got != want {
			t.Errorf("the repos of %q are %q, want %q", parent, got, want)
		}
	}
	if o, ok := tx.Get("file", "a/z/x/y/3"); !ok || o["size"] != json.Number("3") {
		t.Errorf("a key with a number: %v, %v", o, ok)
	}
	if _, ok := tx.Get("repo", "z"); ok {
		t.Error("a child is found without its parent")
	}
	put(t, tx, "repo", "a", Object{"name": "z", "size": 9}) // it stays where it was
	if got := tx.List("repo", "a"); names(got) != "z y" || got[0]["size"] != json.Number("9") {
		t.Errorf("after a second put: %v", got)
	}
	o, _ := tx.Get("org", "a")
	o["name"] = "changed"
	if again, _ := tx.Get("org", "a"); again["name"] != "a" {
		t.Error("a copy that was changed changed the store")
	}
	if got := tx.Public("repo", Object{"name": "z", "secret": 1}); !reflect.DeepEqual(got, Object{"name": "z"}) {
		t.Errorf("the public object is %v", got)
	}
}

// Ids of 64 bits are what they were, and two that are neighbours are two objects.
func TestLargeNumbers(t *testing.T) {
	tx := filled(t)
	const large = int64(1)<<53 + 1
	for _, size := range []any{large, large - 1, json.Number("12345678901234567890"), 2.0} {
		put(t, tx, "file", "a/z", Object{"name": "n", "size": size})
	}
	for key, want := range map[string]json.Number{"9007199254740993": "9007199254740993", "9007199254740992": "9007199254740992", "12345678901234567890": "12345678901234567890", "2": "2"} {
		if o, ok := tx.Get("file", "a/z/n/"+key); !ok || o["size"] != want {
			t.Errorf("%s: got %v, %v", key, o, ok)
		}
	}
}

func TestDeleteTakesTheChildren(t *testing.T) {
	tx := filled(t)
	if !tx.Delete("org", "a") || tx.Delete("org", "a") {
		t.Error("an object can be deleted once")
	}
	if got := names(tx.List("repo", "")) + "|" + names(tx.List("file", "")); got != "z|" {
		t.Errorf("left are %q", got)
	}
}

func TestATransactionLeavesTheStateAlone(t *testing.T) {
	before := filled(t)
	tx := before.store.begin(before.state)
	put(t, tx, "org", "", Object{"name": "c"})
	tx.Delete("org", "a")
	if got := names(before.List("org", "")) + "|" + names(before.List("repo", "")); got != "a b|z y z" {
		t.Errorf("the state is now %q", got)
	}
	if got := names(tx.List("org", "")); got != "b c" {
		t.Errorf("the transaction has %q", got)
	}
}

func TestPutRefuses(t *testing.T) {
	for want, put := range map[string]func(*Tx) error{
		"there is no resource team":     func(tx *Tx) error { return tx.Put("team", "", Object{"name": "a"}) },
		"name: type":                    func(tx *Tx) error { return tx.Put("org", "", Object{"name": 1}) },
		"secret: is not declared":       func(tx *Tx) error { return tx.Put("org", "", Object{"name": "a", "secret": 1}) },
		"repo needs the key of its org": func(tx *Tx) error { return tx.Put("repo", "", Object{"name": "a"}) },
		"org has no parent":             func(tx *Tx) error { return tx.Put("org", "a", Object{"name": "a"}) },
		"there is no org c":             func(tx *Tx) error { return tx.Put("repo", "c", Object{"name": "a"}) },
		"size: is a part of the key":    func(tx *Tx) error { return tx.Put("file", "a/z", Object{"name": "a"}) },
		"size: is a part of the key, and must be a text or a whole number": func(tx *Tx) error { return tx.Put("file", "a/z", Object{"name": "a", "size": 1.5}) },
		"the key a/z/x/y/3 is another file's": func(tx *Tx) error {
			put(t, tx, "repo", "a", Object{"name": "z/x"})
			return tx.Put("file", "a/z/x", Object{"name": "y", "size": 3})
		},
		"the key a/z/x/y/3 is another file's, whose fields": func(tx *Tx) error { return tx.Put("file", "a/z", Object{"name": "x", "size": "y/3"}) },
		"the object has no JSON form":                       func(tx *Tx) error { return tx.Put("org", "", Object{"name": func() {}}) },
	} {
		if err := put(filled(t)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
	if _, err := newStore([]contract.Resource{{Name: "x", Schema: "other"}}, []schemas{words{}}); err == nil || !strings.Contains(err.Error(), "no specification has the schema other") {
		t.Errorf("got %v", err)
	}
}

func TestIDs(t *testing.T) {
	seen := map[int64]string{}
	for _, resource := range []string{"org", "repo"} {
		for _, key := range []string{"a", "b", "a/b"} {
			id := ID(resource, key)
			if id < 1 || id > math.MaxInt32 || seen[id] != "" || id != ID(resource, key) {
				t.Errorf("%s %s has the id %d, as %q", resource, key, id, seen[id])
			}
			seen[id] = resource + key
			if r, k, ok := ReadNodeID(NodeID(resource, key)); !ok || r != resource || k != key {
				t.Errorf("the node id of %s %s reads as %s %s", resource, key, r, k)
			}
		}
	}
	for n, want := range map[uint32]int64{0: 1, 1: 2, math.MaxInt32 - 1: math.MaxInt32, math.MaxInt32: 1, math.MaxUint32: 1} {
		if got := within(n); got != want {
			t.Errorf("%d gives the id %d", n, got)
		}
	}
	for _, id := range []string{"***", "eA"} {
		if _, _, ok := ReadNodeID(id); ok {
			t.Errorf("%s reads as a node id", id)
		}
	}
	if got := ID("org", "a"); got != 1879786445 {
		t.Errorf("the id of an object changed, and with it every recorded run: %d", got)
	}
}
