// Package conformance drives the reference emulator with go-github and githubv4, as a plugin does with its own.
package conformance

import (
	"context"
	"maps"
	"net/http"
	"strings"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/google/go-github/v93/github"
	"github.com/shurcooL/githubv4"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
)

// Client is both libraries, as a plugin has them that needs both APIs.
type Client struct {
	*github.Client
	Graph *githubv4.Client
}

func newClient(e conformance.Endpoint) (Client, error) {
	transport := http.RoundTripper(&bearer{e.Auth.Token, e.Transport})
	if e.Auth.Kind == "github-app" {
		app, err := ghinstallation.New(e.Transport, e.Auth.App.ID, e.Auth.App.InstallationID, e.Auth.App.Key)
		if err != nil {
			return Client{}, err
		}
		app.BaseURL = strings.TrimSuffix(e.URL, "/")
		transport = app
	}
	signed := &http.Client{Transport: transport}
	rest, err := github.NewClient(github.WithHTTPClient(signed), github.WithURLs(&e.URL, &e.URL))
	return Client{rest, githubv4.NewEnterpriseClient(e.GraphQLURL, signed)}, err
}

type bearer struct {
	token string
	next  http.RoundTripper
}

func (b *bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

var bindings = map[string]conformance.Call[Client]{
	"orgs/get": func(ctx context.Context, c Client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Organizations.Get(ctx, in.Path("org"))
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"orgs/list": func(ctx context.Context, c Client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Organizations.ListAll(ctx, &github.OrganizationsListOptions{Since: int64(in.Int("since")), PerPage: in.Int("per_page")})
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"orgs/list-members": func(ctx context.Context, c Client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Organizations.ListMembers(ctx, in.Path("org"), &github.ListMembersOptions{
			Role: in.Query("role"), Filter: in.Query("filter"), ListOptions: github.ListOptions{Page: in.Int("page"), PerPage: in.Int("per_page")},
		})
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"teams/list": func(ctx context.Context, c Client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Teams.ListTeams(ctx, in.Path("org"), &github.ListOptions{Page: in.Int("page"), PerPage: in.Int("per_page")})
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"repos/get-content": func(ctx context.Context, c Client, in conformance.Input) (conformance.Output, error) {
		o, _, r, err := c.Repositories.GetContents(ctx, in.Path("owner"), in.Path("repo"), in.Path("path"), &github.RepositoryContentGetOptions{Ref: in.Query("ref")})
		return conformance.Out(o, conformance.NextPage(r)), err
	},
}

type pageInfo struct {
	HasNextPage githubv4.Boolean
	EndCursor   githubv4.String
}

// organization reads both connections at once, as a plugin does that wants both.
type organization struct {
	Organization *struct {
		ID                 githubv4.ID
		Login              githubv4.String
		IPAllowListEntries struct {
			Nodes []struct {
				ID             githubv4.ID
				AllowListValue githubv4.String
				Name           *githubv4.String
				IsActive       githubv4.Boolean
				CreatedAt      githubv4.DateTime
			}
			PageInfo   pageInfo
			TotalCount githubv4.Int
		} `graphql:"ipAllowListEntries(first: $entries, after: $entriesAfter)"`
		Teams struct {
			Nodes []struct {
				ID   githubv4.ID
				Slug githubv4.String
				Name githubv4.String
			}
			PageInfo pageInfo
		} `graphql:"teams(first: $teams, after: $teamsAfter, query: $query)"`
	} `graphql:"organization(login: $login)"`
}

// optional is a variable that a query always declares, with a null when the case gives no value.
func optional(in conformance.Input, name string) *githubv4.String {
	if text, ok := in.Value(name).(string); ok {
		return githubv4.NewString(githubv4.String(text))
	}
	return nil
}

func init() {
	bindings["Query.organization"] = func(ctx context.Context, c Client, in conformance.Input) (conformance.Output, error) {
		const entries, teams = "Organization.ipAllowListEntries.", "Organization.teams."
		var q organization
		login, _ := in.Value("login").(string)
		err := c.Graph.Query(ctx, &q, map[string]any{"login": githubv4.String(login),
			"entries": githubv4.Int(in.Int(entries + "first")), "entriesAfter": optional(in, entries+"after"),
			"teams": githubv4.Int(in.Int(teams + "first")), "teamsAfter": optional(in, teams+"after"), "query": optional(in, teams+"query")})
		if err != nil || q.Organization == nil {
			return conformance.Output{}, err
		}
		// A case goes through one of the two, and the other one keeps its first page.
		next := conformance.NextPage(q.Organization.IPAllowListEntries.PageInfo)
		if next == "" {
			next = conformance.NextPage(q.Organization.Teams.PageInfo)
		}
		return conformance.Out(q, next), nil
	}
	bindings["Query.node"] = func(ctx context.Context, c Client, in conformance.Input) (conformance.Output, error) {
		var q struct {
			Node *struct {
				ID    githubv4.ID
				Entry struct{ Name *githubv4.String } `graphql:"... on IpAllowListEntry"`
			} `graphql:"node(id: $id)"`
		}
		err := c.Graph.Query(ctx, &q, map[string]any{"id": githubv4.ID(in.Value("id"))})
		return conformance.Out(q, ""), err
	}
}

// Suite is the reference emulator with go-github and githubv4.
func Suite() conformance.Suite[Client] {
	return conformance.Suite[Client]{Contract: refemu.Contract, Register: handlers.Register, NewClient: newClient, Bindings: maps.Clone(bindings)}
}
