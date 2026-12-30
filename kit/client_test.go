package kit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/google/go-github/v93/github"
)

// realClients are go-github with a token, and through ghinstallation as an App.
func realClients(t *testing.T) (server *httptest.Server, clients map[string]*github.Client) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "creds.json")
	s, err := New(contractWith(t, nil), WithCredsFile(file))
	if err != nil {
		t.Fatal(err)
	}
	s.Handle("orgs/get", getOrg)
	s.Handle("teams/list", func(r *Request) (*Response, error) { return Page(r, r.Store.List("team", r.Path["org"])) })
	server = httptest.NewServer(s.Handler())
	t.Cleanup(server.Close)
	creds := s.Creds()
	app, err := ghinstallation.NewKeyFromFile(http.DefaultTransport, creds.App.ID, creds.App.InstallationID, filepath.Join(filepath.Dir(file), creds.App.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	app.BaseURL = server.URL
	return server, map[string]*github.Client{
		"token": client(t, server, &http.Client{Transport: bearer(creds.Token)}),
		"app":   client(t, server, &http.Client{Transport: app}),
		"wrong": client(t, server, &http.Client{Transport: bearer("emu_bad_token")}),
	}
}

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

func client(t *testing.T, server *httptest.Server, c *http.Client) *github.Client {
	t.Helper()
	base := server.URL + "/"
	out, err := github.NewClient(github.WithHTTPClient(c), github.WithURLs(&base, &base))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRealClientsReadPages(t *testing.T) {
	_, clients := realClients(t)
	for _, name := range []string{"token", "app"} {
		options, pages, teams := &github.ListOptions{PerPage: 1}, 0, map[string]bool{}
		for {
			list, resp, err := clients[name].Teams.ListTeams(t.Context(), "example-org", options)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			pages++
			for _, team := range list {
				teams[team.GetSlug()] = true
			}
			if resp.NextPage == 0 {
				break
			}
			options.Page = resp.NextPage
		}
		if pages != 3 || len(teams) != 3 {
			t.Errorf("%s: %d pages with %v", name, pages, teams)
		}
	}
	_, _, err := clients["wrong"].Organizations.Get(t.Context(), "example-org")
	if e, ok := errors.AsType[*github.ErrorResponse](err); !ok || e.Response.StatusCode != 401 || e.Message != "Bad credentials" {
		t.Errorf("a wrong token gives %v", err)
	}
}

// The client remembers a limit by its own clock and calls again when it is over.
func TestRealClientSurvivesLimits(t *testing.T) {
	server, clients := realClients(t)
	c := clients["token"]
	get := func(ctx context.Context) error {
		_, _, err := c.Organizations.Get(ctx, "example-org")
		return err
	}
	for name, tc := range map[string]struct {
		fault  string
		limits func(error) bool
	}{
		"primary":   {`{"kind": "rate-limit", "op": "*", "times": 1, "resetIn": "1s"}`, func(err error) bool { _, ok := errors.AsType[*github.RateLimitError](err); return ok }},
		"secondary": {`{"kind": "secondary-rate-limit", "op": "*", "times": 1, "retryAfter": "1s"}`, func(err error) bool { _, ok := errors.AsType[*github.AbuseRateLimitError](err); return ok }},
	} {
		plant(t, server.Config.Handler, tc.fault)
		if err := get(t.Context()); !tc.limits(err) {
			t.Errorf("%s: the client reads the limit as %T %v", name, err, err)
		}
		if err := get(t.Context()); !tc.limits(err) {
			t.Errorf("%s: the client calls again at once: %v", name, err)
		}
		time.Sleep(2100 * time.Millisecond) // the reset is written in whole seconds
		if err := get(t.Context()); err != nil {
			t.Errorf("%s: after the limit: %v", name, err)
		}
	}
}
