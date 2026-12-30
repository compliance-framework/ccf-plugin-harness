// Package conformance drives the reference emulator with go-github, as a plugin does with its own.
package conformance

import (
	"context"
	"maps"
	"net/http"
	"strings"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/google/go-github/v93/github"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
)

type client = *github.Client

func newClient(e conformance.Endpoint) (client, error) {
	transport := http.RoundTripper(&bearer{e.Auth.Token, e.Transport})
	if e.Auth.Kind == "github-app" {
		app, err := ghinstallation.New(e.Transport, e.Auth.App.ID, e.Auth.App.InstallationID, e.Auth.App.Key)
		if err != nil {
			return nil, err
		}
		app.BaseURL = strings.TrimSuffix(e.URL, "/")
		transport = app
	}
	return github.NewClient(github.WithHTTPClient(&http.Client{Transport: transport}), github.WithURLs(&e.URL, &e.URL))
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

var bindings = map[string]conformance.Call[client]{
	"orgs/get": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Organizations.Get(ctx, in.Path("org"))
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"orgs/list": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Organizations.ListAll(ctx, &github.OrganizationsListOptions{Since: int64(in.Int("since")), PerPage: in.Int("per_page")})
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"orgs/list-members": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Organizations.ListMembers(ctx, in.Path("org"), &github.ListMembersOptions{
			Role: in.Query("role"), Filter: in.Query("filter"), ListOptions: github.ListOptions{Page: in.Int("page"), PerPage: in.Int("per_page")},
		})
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"teams/list": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Teams.ListTeams(ctx, in.Path("org"), &github.ListOptions{Page: in.Int("page"), PerPage: in.Int("per_page")})
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"repos/get-content": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, _, r, err := c.Repositories.GetContents(ctx, in.Path("owner"), in.Path("repo"), in.Path("path"), &github.RepositoryContentGetOptions{Ref: in.Query("ref")})
		return conformance.Out(o, conformance.NextPage(r)), err
	},
}

// Suite is the reference emulator with go-github.
func Suite() conformance.Suite[client] {
	return conformance.Suite[client]{Contract: refemu.Contract, Register: handlers.Register, NewClient: newClient, Bindings: maps.Clone(bindings)}
}
