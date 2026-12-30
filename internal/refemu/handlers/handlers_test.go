package handlers

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"
	"github.com/shurcooL/githubv4"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

func TestMain(m *testing.M) { offline.Main(m) }

// rig is the reference emulator behind the proxy, with go-github as its client.
type rig struct {
	*github.Client
	graph    *githubv4.Client
	emulator *httptest.Server
	proxy    *proxy.Proxy
	report   *report.Writer
	token    string
	out      string
}

func newRig(t *testing.T, fault string) *rig {
	t.Helper()
	register, err := With(fault)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r := &rig{out: filepath.Join(dir, "out")}
	s, err := kit.New(refemu.Contract, kit.WithCredsFile(filepath.Join(dir, "creds.json")))
	if err != nil {
		t.Fatal(err)
	}
	register(s)
	r.token, r.emulator = s.Creds().Token, httptest.NewServer(s.Handler())
	t.Cleanup(r.emulator.Close)
	creds, err := proxy.ReadCredentials(filepath.Join(dir, "creds.json"))
	if err != nil {
		t.Fatal(err)
	}
	folder, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	if r.report, err = report.New(r.out, report.Options{Scope: folder.Scope, Config: folder.Config, FailOn: "bar"}); err != nil {
		t.Fatal(err)
	}
	r.proxy, err = proxy.Start(t.Context(), proxy.Options{Folder: folder, Report: r.report, Upstream: r.emulator.URL, Credentials: creds, Listen: "127.0.0.1:0", Forward: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.proxy.Close(context.Background()) })
	base := r.proxy.URL() + "/"
	r.Client = r.client(t, github.WithURLs(&base, &base))
	r.graph = githubv4.NewEnterpriseClient(r.proxy.URL()+folder.GraphQLPath(), r.Client.Client())
	return r
}

func (r *rig) client(t *testing.T, more ...github.ClientOptionsFunc) *github.Client {
	t.Helper()
	forward, err := url.Parse(r.proxy.ForwardURL())
	if err != nil {
		t.Fatal(err)
	}
	c, err := github.NewClient(append(more, github.WithHTTPClient(&http.Client{Transport: &authorized{r.token, &http.Transport{Proxy: func(q *http.Request) (*url.URL, error) {
		if q.URL.Hostname() == "127.0.0.1" {
			return nil, nil
		}
		return forward, nil
	}}}}))...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type authorized struct {
	token string
	next  http.RoundTripper
}

func (a *authorized) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+a.token)
	return a.next.RoundTrip(r)
}

// end stops the proxy, and gives the records and what the bar says of them.
func (r *rig) end(t *testing.T) ([]*contract.Record, *report.Result) {
	t.Helper()
	if err := errors.Join(r.proxy.Close(t.Context()), r.report.Close()); err != nil {
		t.Fatal(err)
	}
	gate, err := report.NewGate("bar", "none")
	if err != nil {
		t.Fatal(err)
	}
	result, err := gate.Judge(r.out)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(r.out, contract.TranscriptFile))
	if err != nil {
		t.Fatal(err)
	}
	var records []*contract.Record
	for line := range strings.Lines(string(data)) {
		record, err := contract.ParseRecord("record.json", []byte(line))
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	return records, result
}

func (r *rig) get(ctx context.Context, path string) error {
	req, err := r.NewRequest(ctx, http.MethodGet, path, nil)
	if err == nil {
		_, err = r.Do(req, nil)
	}
	return err
}

// The table of the design: what the harness has to say of each fault, planted in the emulator or in the
// client.
func TestPlantedFaults(t *testing.T) {
	const org = "example-org"
	getOrg := func(ctx context.Context, r *rig) error { _, _, err := r.Organizations.Get(ctx, org); return err }
	teams := func(page int) func(context.Context, *rig) error {
		return func(ctx context.Context, r *rig) error {
			_, _, err := r.Teams.ListTeams(ctx, org, &github.ListOptions{PerPage: 2, Page: page})
			return err
		}
	}
	members := func(role string) func(context.Context, *rig) error {
		return func(ctx context.Context, r *rig) error {
			_, _, err := r.Organizations.ListMembers(ctx, org, &github.ListMembersOptions{Role: role})
			return err
		}
	}
	orgs := func(ctx context.Context, r *rig) error {
		_, _, err := r.Organizations.ListAll(ctx, &github.OrganizationsListOptions{PerPage: 2})
		return err
	}
	path := func(path string) func(context.Context, *rig) error {
		return func(ctx context.Context, r *rig) error { return r.get(ctx, path) }
	}
	type entries struct { // query A of the design
		Organization struct {
			IPAllowListEntries struct {
				Nodes []struct {
					ID   githubv4.ID
					Name githubv4.String
				}
			} `graphql:"ipAllowListEntries(first: 1)"`
		} `graphql:"organization(login: \"example-org\")"`
	}
	queryA := func(ctx context.Context, r *rig) error { return r.graph.Query(ctx, &entries{}, nil) }
	seen := map[string]bool{}
	for _, tc := range []struct {
		name    string // a value of --fault, or a fault of the client
		call    func(context.Context, *rig) error
		verdict contract.Verdict
		op      string
		kind    string // of the only finding
		fails   bool   // the client has an error
	}{
		{"none", getOrg, contract.OK, "orgs/get", "", false},
		{"field-missing", getOrg, contract.ResponseViolation, "orgs/get", contract.ResBodyInvalid, false},
		{"wrong-type", getOrg, contract.ResponseViolation, "orgs/get", contract.ResBodyInvalid, true},
		{"wrong-enum", teams(1), contract.ResponseViolation, "teams/list", contract.ResBodyInvalid, false},
		{"field-undeclared", getOrg, contract.ResponseViolation, "orgs/get", contract.ResFieldUndeclared, false},
		{"status-undeclared", getOrg, contract.ResponseViolation, "orgs/get", contract.ResStatusUndeclared, true},
		{"fault-header-forged", getOrg, contract.ResponseViolation, "orgs/get", contract.ResStatusUndeclared, true},
		{"error-envelope", func(ctx context.Context, r *rig) error {
			_, _, err := r.Organizations.Get(ctx, "no-such-org")
			return err
		}, contract.ResponseViolation, "orgs/get", contract.ResErrorEnvelope, true},
		{"next-on-last-page", teams(2), contract.ResponseViolation, "teams/list", contract.ResPagination, false},
		{"next-other-host", teams(1), contract.ResponseViolation, "teams/list", contract.ResPagination, false},
		{"page-too-long", teams(1), contract.ResponseViolation, "teams/list", contract.ResPagination, false},
		{"filter-ignored", members("member"), contract.OK, "orgs/list-members", "", false}, // the specification does not say that this is wrong; a case of the conformance suite does
		{"id-as-offset", orgs, contract.OK, "orgs/list", "", false},                        // nor that this is
		{"required-ignored", func(ctx context.Context, r *rig) error {
			_, _, err := r.Teams.ListTeams(ctx, "no-such-org", nil)
			return err
		}, contract.OK, "teams/list", "", false}, // nor this
		{"handler-missing", members(""), contract.NotImplemented, "orgs/list-members", "", true},
		{"graphql-null", queryA, contract.ResponseViolation, "Query.organization", contract.ResBodyInvalid, false},
		{"graphql-extra-key", queryA, contract.ResponseViolation, "Query.organization", contract.ResBodyInvalid, true},
		{"graphql-resolver-missing", queryA, contract.NotImplemented, "Query.organization", "", true},

		{"request-enum", members("owner"), contract.RequestViolation, "orgs/list-members", contract.ReqParamInvalid, true},
		{"request-unscoped", func(ctx context.Context, r *rig) error {
			_, _, err := r.Organizations.ListHooks(ctx, org, nil)
			return err
		}, contract.UnscopedOperation, "orgs/list-webhooks", "", true},
		{"request-unknown", path("orgs/example-org/sso"), contract.UnknownOperation, "", "", true},
		{"request-unscoped-invalid", path("orgs/example-org/hooks?per_page=abc"), contract.UnscopedOperation, "orgs/list-webhooks", "", true},
		{"graphql-unscoped-field", func(ctx context.Context, r *rig) error { // query B
			var q struct {
				Organization struct{ SamlIdentityProvider struct{ ID githubv4.ID } } `graphql:"organization(login: \"example-org\")"`
			}
			return r.graph.Query(ctx, &q, nil)
		}, contract.UnscopedOperation, "Query.organization", "", true},
	} {
		seen[tc.name] = true
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fault := tc.name
			if !slices.Contains(Faults(), fault) {
				fault = None
			}
			r := newRig(t, fault)
			if err := tc.call(t.Context(), r); (err != nil) != tc.fails {
				t.Errorf("the client has the error %v", err)
			}
			records, result := r.end(t)
			if len(records) != 1 || records[0].Verdict != tc.verdict || records[0].Op != tc.op {
				t.Fatalf("got %+v", records)
			}
			for _, f := range records[0].Findings {
				if f.Kind != tc.kind {
					t.Errorf("got the finding %+v, want %q", f, tc.kind)
				}
			}
			if (len(records[0].Findings) > 0) != (tc.kind != "") || (len(result.Reasons) > 0) != (tc.verdict != contract.OK) || len(result.NotJudged) != 0 {
				t.Errorf("%d findings, and the gate says %+v", len(records[0].Findings), result)
			}
		})
	}
	for _, name := range Faults() {
		if !seen[name] {
			t.Errorf("%s is not tried", name)
		}
	}
	t.Run("base-url-ignored", func(t *testing.T) {
		r := newRig(t, None)
		if _, _, err := r.client(t).Organizations.Get(t.Context(), org); err == nil {
			t.Error("the vendor answered")
		}
		if records, result := r.end(t); len(records) != 0 || len(result.Reasons) != 1 || !strings.HasPrefix(result.Reasons[0], "run.escape: api.github.com:443, once") {
			t.Errorf("got %+v with %+v", records, result)
		}
	})
}

// What a client may do, and what the emulator is told to do, is ok.
func TestTheReferenceEmulator(t *testing.T) {
	r := newRig(t, None)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	count := func(role string) int {
		t.Helper()
		list, _, err := r.Organizations.ListMembers(ctx, "example-org", &github.ListMembersOptions{Role: role})
		if err != nil {
			t.Error(err)
		}
		return len(list)
	}
	if all, admins, others := count(""), count("admin"), count("member"); all != 4 || admins != 3 || others != 1 {
		t.Errorf("%d members, %d admins, %d others", all, admins, others)
	}
	file, _, _, err := r.Repositories.GetContents(ctx, "example-org", "example-app", ".github/CODEOWNERS", nil)
	if err != nil {
		t.Fatal(err)
	}
	if text, err := file.GetContent(); err != nil || text != "* @example\n" {
		t.Errorf("the file holds %q, %v", text, err)
	}
	if _, _, _, err := r.Repositories.GetContents(ctx, "example-org", "example-app", "none", nil); err == nil {
		t.Error("a file that does not exist is found")
	}
	for ref, there := range map[string]bool{"main": true, "x": false} {
		if _, _, _, err := r.Repositories.GetContents(ctx, "example-org", "example-app", ".github/CODEOWNERS", &github.RepositoryContentGetOptions{Ref: ref}); (err == nil) != there {
			t.Errorf("the file on the branch %s: %v", ref, err)
		}
	}
	// By the ids, as the vendor documents it: the link and the id of the last one lead to the same place.
	var logins []string
	for since, pages := int64(0), 0; pages < 9; pages++ {
		page, resp, err := r.Organizations.ListAll(ctx, &github.OrganizationsListOptions{Since: since, PerPage: 2})
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		for _, org := range page {
			logins = append(logins, org.GetLogin())
			if org.GetID() <= since {
				t.Errorf("%d comes after %d", org.GetID(), since)
			}
			since = org.GetID()
		}
		if resp.NextPage != 0 && int64(resp.NextPage) != since {
			t.Errorf("the link leads to %d, and the last id is %d", resp.NextPage, since)
		}
	}
	slices.Sort(logins)
	if !slices.Equal(logins, []string{"example-org", "more-org-1", "more-org-2", "other-org"}) {
		t.Errorf("all organizations: %v", logins)
	}
	if _, _, err := r.Teams.ListTeams(ctx, "example-org", &github.ListOptions{PerPage: 500}); err != nil { // the limit is in the prose only
		t.Error(err)
	}
	for _, tc := range []struct {
		fault  string
		status int
	}{
		{`{"kind": "status", "op": "orgs/get", "times": 1, "status": 401}`, 401},
		{`{"kind": "server-error", "op": "orgs/get", "times": 1, "status": 503}`, 503},
	} {
		req, err := http.NewRequest(http.MethodPut, r.emulator.URL+"/_emu/faults", strings.NewReader(`{"faults": [`+tc.fault+`]}`))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusNoContent {
			t.Fatalf("%s: %+v, %v", tc.fault, resp, err)
		}
		_ = resp.Body.Close()
		if _, resp, _ := r.Organizations.Get(ctx, "example-org"); resp == nil || resp.StatusCode != tc.status {
			t.Errorf("%s: got %+v", tc.fault, resp)
		}
	}
	records, result := r.end(t)
	if len(result.Reasons)+len(result.NotJudged) != 0 {
		t.Errorf("the gate says %+v", result)
	}
	for _, record := range records {
		if record.Verdict != contract.OK {
			t.Errorf("%s: %s with %+v", record.Op, record.Verdict, record.Findings)
		}
	}
}

func TestAnActorWithoutPermission(t *testing.T) {
	s, err := kit.New(refemu.Contract, kit.WithCredsFile(filepath.Join(t.TempDir(), "creds.json")))
	if err != nil {
		t.Fatal(err)
	}
	Register(s)
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	const seed = "apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: limited, description: x }\nextends: baseline\nauth: [{ token: limited, permissions: { members: none, contents: none } }]\nstate: {}\n"
	resp, err := http.Post(server.URL+"/_emu/seed", "application/yaml", strings.NewReader(seed))
	if err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, text)
	}
	c := &http.Client{Transport: &authorized{s.Creds().Actors["limited"], http.DefaultTransport}}
	for path, want := range map[string]int{"/orgs/example-org": 200, "/orgs/example-org/members": 403, "/orgs/example-org/teams": 403, "/repos/example-org/example-app/contents/.github/CODEOWNERS": 403} {
		resp, err := c.Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, resp.StatusCode, want)
		}
	}
}

func TestWithRefuses(t *testing.T) {
	if _, err := With("wrong"); err == nil || !strings.Contains(err.Error(), `"wrong" is no fault; there are none, field-missing, wrong-type,`) {
		t.Errorf("got %v", err)
	}
}
