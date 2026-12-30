package main

import (
	"net/http"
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
		"REST":    {rest, list("per_page=1") + list("per_page=1&page=2") + list("per_page=1&page=3"), list("per_page=1") + list("per_page=1&page=2"), "teams/list", "teams/list, with use: read: an answer said that there is a next page, and"},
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

// A client that calls the address of the next page as it stands is right, also when the vendor says more in it than the client
// asked for: what it takes by default. One that turns the page of one list of two is not.
func TestAClientThatFollowsTheAddress(t *testing.T) {
	creds := filepath.Join(t.TempDir(), "creds.json")
	s, err := kit.New(os.DirFS(referenceContract), kit.WithCredsFile(creds))
	if err != nil {
		t.Fatal(err)
	}
	handlers.Register(s)
	emulator := s.Handler()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		emulator.ServeHTTP(&linkWriter{ResponseWriter: w}, r)
	}))
	t.Cleanup(server.Close)
	const get = `curl -sS -D - -o /dev/null -H "Authorization: Bearer $EMU_TOKEN" `
	// follow goes on until there is no next page. It says how many pages there were.
	const follow = `follow() { url="$1"; n=0; while [ -n "$url" ] && [ $n -lt "$2" ]; do n=$((n+1)); url=$(` + get + `"$url" | tr -d '\r' | sed -n 's/^[Ll]ink: .*<\([^>]*\)>; rel="next".*/\1/p'); done; echo "$n pages"; }; `
	const list = `"${EMU_URL%/}/orgs/example-org/members?per_page=1&role=`
	for script, read := range map[string]bool{
		follow + "follow " + list + `all" 99`:                               true,
		follow + "follow " + list + `all" 99; follow ` + list + `admin" 99`: true,
		follow + "follow " + list + `all" 2`:                                false,
		follow + "follow " + list + `all" 99; follow ` + list + `admin" 1`:  false,
		follow + "follow " + list + `admin" 1; follow ` + list + `all" 99`:  false,
	} {
		got := harnessRun(t, []string{"--contract", referenceContract, "--upstream", server.URL, "--creds", creds}, "sh", "-c", script)
		if unread := strings.Contains(got.stderr, "a next page that no call asked for: orgs/list-members"); got.code != 0 || unread == read || strings.Contains(got.stdout, "0 pages") {
			t.Errorf("%s\nexit code %d with %s %s", script, got.code, got.stdout, got.stderr)
		}
	}
}

// linkWriter adds a parameter that the request did not have to the address of each other page.
type linkWriter struct{ http.ResponseWriter }

func (w *linkWriter) WriteHeader(status int) {
	if link := w.Header().Get("Link"); link != "" {
		w.Header().Set("Link", strings.ReplaceAll(link, ">;", "&filter=all>;"))
	}
	w.ResponseWriter.WriteHeader(status)
}
