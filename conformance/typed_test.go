package conformance

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

type text string

type when struct{ time.Time }

type named struct{ Name text }

// A library for GraphQL has the text of the query in its tags, or the names of the answer in other letters.
func TestTypedAnswer(t *testing.T) {
	t.Parallel()
	type found struct {
		Typename text                      `graphql:"__typename"`
		Shop     struct{ Name, City text } `graphql:"... on Shop"`
		Person   struct {
			Name text
			Born *when
		} `graphql:"... on Person"`
	}
	type query struct {
		Org struct {
			named
			DatabaseID int
			Teams      struct {
				Nodes      []*struct{ Slug text }
				TotalCount int
			} `graphql:"teams(first: $n, after: $c)"`
			Mine   *named `graphql:"mine: owner"`
			Plan   *text
			hidden int
			Left   int `json:"-"`
		} `graphql:"org(login: $login)"`
		Search []found `graphql:"search @include(if: $yes)"`
		Any    any
	}
	var q query
	q.Org.Name, q.Org.DatabaseID, q.Org.hidden = "a", 5, 1
	q.Org.Teams.Nodes = []*struct{ Slug text }{{"x"}, nil}
	q.Search = []found{{Typename: "Person"}}
	q.Search[0].Person.Name, q.Search[0].Person.Born = "p", &when{time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	answer, err := decoded([]byte(`{"org": {"name": "a", "databaseId": 5}, "search": [{"__typename": "Person", "name": "p", "born": "2026-01-01T00:00:00Z"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got, err := typedAnswer(&q, answer)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(got)
	if want := `{"any":null,"org":{"databaseId":5,"mine":null,"name":"a","plan":null,"teams":{"nodes":[{"slug":"x"},null],"totalCount":0}},"search":[{"__typename":"Person","born":"2026-01-01T00:00:00Z","city":"","name":"p"}]}`; err != nil || string(data) != want {
		t.Errorf("got %s, %v\nwant %s", data, err, want)
	}
	if _, err := typedAnswer(struct{ F func() }{func() {}}, nil); err == nil {
		t.Error("a function has a form in JSON")
	}
}

func TestRestrict(t *testing.T) {
	t.Parallel()
	one := func(s string) []any {
		v, err := decoded([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return v.([]any)
	}
	stored, answered, missing := restrict(
		one(`[{"login": "a", "node_id": "n", "id": 1, "more": 2, "in": {"x": 1, "y": 2}, "list": [{"a": 1, "b": 2}]}, "text"]`),
		one(`[{"login": "a", "id": "n", "name": "N", "in": {"x": 1, "z": 3}, "list": [{"a": 1}]}, "text"]`), map[string]string{"id": "node_id", "name": "none"})
	want := `[{"id":"n","in":{"x":1},"list":[{"a":1}],"login":"a"},"text"]`
	a, _ := json.Marshal(stored)
	b, _ := json.Marshal(answered)
	if string(a) != want || string(b) != want || fmt.Sprint(missing) != "[/in/z /name]" {
		t.Errorf("got %s and %s, without %q", a, b, missing)
	}
}

func TestNextPageOfAConnection(t *testing.T) {
	t.Parallel()
	type info struct {
		HasNextPage bool
		EndCursor   *text
	}
	end := text("c")
	for want, one := range map[string]any{"c": info{true, &end}, "": info{false, &end}} {
		if got := NextPage(one); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if got := NextPage(info{true, nil}); got != "" {
		t.Errorf("without a cursor: %q", got)
	}
}
