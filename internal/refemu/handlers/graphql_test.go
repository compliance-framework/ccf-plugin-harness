package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/shurcooL/githubv4"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

type pageInfo struct {
	HasNextPage githubv4.Boolean
	EndCursor   githubv4.String
}

// githubv4 reads two nested connections of three pages each, as a plugin does: every page is right by the published
// schema, and the client has each item once.
func TestTwoNestedConnections(t *testing.T) {
	r := newRig(t, None)
	var q struct {
		Organization struct {
			Login              githubv4.String
			IPAllowListEntries struct {
				Nodes []struct {
					AllowListValue githubv4.String
					IsActive       githubv4.Boolean
					CreatedAt      githubv4.DateTime
				}
				PageInfo   pageInfo
				TotalCount githubv4.Int
			} `graphql:"ipAllowListEntries(first: 1, after: $entries)"`
			Teams struct {
				Edges []struct {
					Cursor githubv4.String
					Node   struct{ Slug githubv4.String }
				}
				PageInfo pageInfo
			} `graphql:"teams(first: 1, after: $teams)"`
		} `graphql:"organization(login: $login)"`
	}
	variables := map[string]any{"login": githubv4.String("example-org"), "entries": (*githubv4.String)(nil), "teams": (*githubv4.String)(nil)}
	var entries, teams []string
	pages := 0
	for ; pages < 9; pages++ {
		q.Organization.IPAllowListEntries.Nodes, q.Organization.Teams.Edges = nil, nil
		if err := r.graph.Query(t.Context(), &q, variables); err != nil {
			t.Fatal(err)
		}
		for _, e := range q.Organization.IPAllowListEntries.Nodes {
			entries = append(entries, string(e.AllowListValue))
		}
		for _, e := range q.Organization.Teams.Edges {
			teams = append(teams, string(e.Node.Slug))
		}
		if !q.Organization.IPAllowListEntries.PageInfo.HasNextPage && !q.Organization.Teams.PageInfo.HasNextPage {
			break
		}
		variables["entries"], variables["teams"] = githubv4.NewString(q.Organization.IPAllowListEntries.PageInfo.EndCursor), githubv4.NewString(q.Organization.Teams.PageInfo.EndCursor)
	}
	if got := fmt.Sprint(entries, teams, q.Organization.IPAllowListEntries.TotalCount); got != "[192.0.2.1 192.0.2.2 192.0.2.3] [team-1 team-2 team-3] 3" {
		t.Errorf("got %s", got)
	}
	records, result := r.end(t)
	if len(records) != 3 || pages != 2 || slices.ContainsFunc(records, func(r *contract.Record) bool { return r.Verdict != contract.OK }) || len(result.Reasons)+len(result.NotJudged) != 0 {
		t.Errorf("%d records after %d pages, and the gate says %+v", len(records), pages, result)
	}
}

// What GitHub says of its connections in prose, and what the emulator does with the arguments.
func TestGraphQLArguments(t *testing.T) {
	r := newRig(t, None)
	type found struct {
		Organization struct {
			Teams struct {
				Nodes []struct{ Slug githubv4.String }
			} `graphql:"teams(first: 5, privacy: $privacy, query: $query, role: $role, orderBy: $order, notificationSetting: $setting)"`
		} `graphql:"organization(login: \"example-org\")"`
	}
	teams := func(change map[string]any) string {
		variables := map[string]any{"privacy": (*githubv4.TeamPrivacy)(nil), "query": (*githubv4.String)(nil), "role": (*githubv4.TeamRole)(nil), "order": (*githubv4.TeamOrder)(nil), "setting": (*TeamNotificationSetting)(nil)}
		for name, value := range change {
			variables[name] = value
		}
		var q found
		if err := r.graph.Query(t.Context(), &q, variables); err != nil {
			return err.Error()
		}
		return fmt.Sprint(q.Organization.Teams.Nodes)
	}
	visible, secret, admin, member, off := githubv4.TeamPrivacyVisible, githubv4.TeamPrivacySecret, githubv4.TeamRoleAdmin, githubv4.TeamRoleMember, TeamNotificationSetting("NOTIFICATIONS_DISABLED")
	const all = "[{team-1} {team-2} {team-3}]"
	for _, tc := range []struct {
		change map[string]any
		want   string
	}{
		{nil, all}, {map[string]any{"privacy": &visible}, all}, {map[string]any{"privacy": &secret}, "[]"}, {map[string]any{"role": &admin}, "[]"}, {map[string]any{"role": &member}, all},
		{map[string]any{"query": githubv4.NewString("TEAM 2")}, "[{team-2}]"}, {map[string]any{"setting": &off}, "[]"},
		{map[string]any{"order": &githubv4.TeamOrder{Field: githubv4.TeamOrderFieldName, Direction: githubv4.OrderDirectionDesc}}, "[{team-3} {team-2} {team-1}]"},
	} {
		if got := teams(tc.change); got != tc.want {
			t.Errorf("%v: got %s, want %s", tc.change, got, tc.want)
		}
	}
	var unbounded struct {
		Organization struct {
			Teams struct{ TotalCount githubv4.Int }
		} `graphql:"organization(login: \"example-org\")"`
	}
	if err := r.graph.Query(t.Context(), &unbounded, nil); err == nil || !strings.Contains(err.Error(), "You must provide a `first` or `last` value") {
		t.Errorf("a page without a size: %v", err)
	}
	var large struct {
		Organization struct {
			Teams struct{ TotalCount githubv4.Int } `graphql:"teams(last: 101)"`
		} `graphql:"organization(login: \"example-org\")"`
	}
	if err := r.graph.Query(t.Context(), &large, nil); err == nil || !strings.Contains(err.Error(), "exceeds the `last` limit of 100 records") {
		t.Errorf("a large page: %v", err)
	}
	// The last answer had errors, and no client may end so.
	if _, result := r.end(t); len(result.Reasons) != 1 || !strings.HasPrefix(result.Reasons[0], "errors: the last answer of Query.organization had one error") {
		t.Errorf("the gate says %+v", result)
	}
}

// What the baseline has nothing for: a team in another one, a token that may not read the teams, and an argument that
// nothing stored can answer.
func TestTeamsInAnotherScenario(t *testing.T) {
	const scenario = `apiVersion: harness.ccf.dev/v1alpha1
kind: Scenario
metadata: { name: other, description: a team in another one and a token without rights }
extends: baseline
auth: [{ token: limited, permissions: { members: none } }]
state:
  team:
    - key: example-org/team-1
      merge: { privacy: secret, parent: { id: 1, type: organization, node_id: x, url: "https://api.github.com/t", members_url: "https://api.github.com/t", name: n, description: d, permission: pull, html_url: "https://github.com/t", repositories_url: "https://api.github.com/t", slug: s } }
`
	files := fstest.MapFS{"scenarios/other.yaml": {Data: []byte(scenario)}}
	if err := fs.WalkDir(refemu.Contract, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(refemu.Contract, name)
		files[name] = &fstest.MapFile{Data: data}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s, err := kit.New(files, kit.WithScenario("other"))
	if err != nil {
		t.Fatal(err)
	}
	Register(s)
	ask := func(token, arguments string) (int, string) {
		body, _ := json.Marshal(map[string]string{"query": `{ organization(login: "example-org") { teams(first: 9, ` + arguments + `) { nodes { slug } } } }`})
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/graphql", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	for arguments, want := range map[string]string{
		"rootTeamsOnly: true": `"nodes":[{"slug":"team-2"},{"slug":"team-3"}]`, "rootTeamsOnly: false": `{"slug":"team-1"}`, "privacy: SECRET": `"nodes":[{"slug":"team-1"}]`,
		"ldapMapped: true": `"nodes":[]`, "ldapMapped: false": `{"slug":"team-1"}`,
	} {
		if code, got := ask(s.Creds().Token, arguments); code != http.StatusOK || !strings.Contains(got, want) {
			t.Errorf("%s: got %d %s, want %s", arguments, code, got, want)
		}
	}
	if code, got := ask(s.Creds().Actors["limited"], "privacy: SECRET"); code != http.StatusOK || !strings.Contains(got, "Resource not accessible by this credential") {
		t.Errorf("a token without rights: got %d %s", code, got)
	}
	if code, got := ask(s.Creds().Token, `userLogins: ["a"]`); code != http.StatusInternalServerError {
		t.Errorf("who is in a team: got %d %s", code, got)
	}
}

// TeamNotificationSetting has the name that the schema has, for the client writes it into the query.
type TeamNotificationSetting string
