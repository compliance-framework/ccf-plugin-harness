package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// A client that never asks for the next page breaks nothing, and reads a part. The run says so, whatever the API is, and
// a gate that wants everything read fails.
func TestAClientThatNeverTurnsThePage(t *testing.T) {
	const curl = `curl -sS -o /dev/null -H "Authorization: Bearer $EMU_TOKEN" `
	rest := func(t *testing.T, script string) result {
		creds := filepath.Join(t.TempDir(), "creds.json")
		s, err := kit.New(os.DirFS(referenceContract), kit.WithCredsFile(creds))
		if err != nil {
			t.Fatal(err)
		}
		handlers.Register(s)
		server := httptest.NewServer(s.Handler())
		t.Cleanup(server.Close)
		return harnessRun(t, []string{"--contract", referenceContract, "--upstream", server.URL, "--creds", creds}, "sh", "-c", script)
	}
	graph := func(t *testing.T, script string) result {
		_, flags := graphServed(t, false)
		return harnessRun(t, flags, "sh", "-c", script)
	}
	grpc := func(t *testing.T, how string) result {
		return depotRun(t, nil, client(t, "crates", "$EMU_GRPC_ENDPOINT", how)...)
	}
	list := func(query string) string { return curl + `"${EMU_URL%/}/orgs/example-org/teams?` + query + `"; ` }
	ask := func(document string) string {
		return curl + `-H "Content-Type: application/json" --data-raw '{"query": "` + strings.ReplaceAll(document, `"`, `\"`) + `"}' "$EMU_GRAPHQL_URL"; `
	}
	const info = `pageInfo { hasNextPage endCursor }`
	teams := ask(`{ org(login: "acme") { teams(first: 9) { nodes { name members(first: 1) { nodes { login } ` + info + ` } } ` + info + ` } } }`)
	for name, tc := range map[string]struct {
		run         func(*testing.T, string) result
		all, first  string
		note, fails string
	}{
		"REST":    {rest, list("per_page=1") + list("per_page=1&page=2"), list("per_page=1"), "teams/list", "teams/list, with use: read: an answer said that there is a next page, and"},
		"GraphQL": {graph, teams + ask(`{ org(login: "acme") { teams(first: 1) { nodes { name members(first: 1, after: "x") { nodes { login } } } } } }`), teams, "Query.org (Team.members)", "Query.org, with use: read: an answer said that there is a next page of Team.members, and"},
		"gRPC":    {grpc, "insecure", "first", listCrates, listCrates + ", with use: read: an answer said that there is a next page, and"},
	} {
		t.Run(name, func(t *testing.T) {
			for script, silent := range map[string]bool{tc.all: true, tc.first: false} {
				got := tc.run(t, script)
				if says := strings.Contains(got.stderr, "harness: note: a next page that no call asked for: "+tc.note+". "); got.code != 0 && !silent || says == silent {
					t.Errorf("follows %v: exit code %d with %s", silent, got.code, got.stderr)
				}
				var out output
				err := run([]string{"report", "gate", "--out", got.out, "--coverage", "read"}, env{stdout: &out, stderr: &out})
				if fails := strings.Contains(out.String(), "coverage: "+tc.fails); fails == silent || exitCode(err) != 1 && !silent {
					t.Errorf("follows %v: the gate gives %d with %s", silent, exitCode(err), out.String())
				}
			}
		})
	}
}
