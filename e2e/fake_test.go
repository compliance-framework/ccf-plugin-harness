package e2e

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"go.yaml.in/yaml/v3"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/internal/relay"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

func TestMain(m *testing.M) { offline.Main(m) }

// fake is a stack in this process: the reference emulator and the proxy are real; the API, the agent with its plugin and its
// policies, and the build tools are not. fault says what goes wrong, by the kind of failure or by a name of its own.
type fake struct {
	t        *testing.T
	fault    string
	dir      string
	emulator *httptest.Server
	died     atomic.Bool // the emulator, which then cuts off every call. It is not closed: another test could have its address then
	api      *httptest.Server
	tools    map[string]string
	admin    string // the admin API of the emulator, when something is in front of it

	proxy   *proxy.Proxy
	reports string
	writer  *report.Writer
	name    string

	mu      sync.Mutex
	fresh   int
	records []stored
	runs    int
	names   []string // of the proxies
	modes   []string // the same
	asked   []string // the modes for which it gave the EMU_ names
	configs []string // of the agent
	tags    []string // of the images that it was given
	repeat  bool
}

type stored struct {
	id, uuid, state string
	violation       string // more than one with a space between them
	labels          map[string]string
	at              time.Time
}

// warnings are what a second client of the plugin says of a call that got nowhere, by the fault. The plugin goes on after it.
var warnings = map[string]string{
	"past-the-proxy-unseen": `Get "https://api.github.com/orgs/example-org": dial tcp 192.0.2.1:443: connect: cannot assign requested address`,
	"past-the-proxy-late":   `Get "https://api.github.com/orgs/example-org": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`,
	"another-host":          `Get "https://raw.github.com/x": dial tcp: lookup raw.github.com on 192.168.128.1:53: no such host`,
}

const agentSecret = "a-secret-of-the-agent-0123456789"

func newFake(t *testing.T, fault string) *fake {
	t.Helper()
	f := &fake{t: t, fault: fault, dir: t.TempDir(), tools: map[string]string{}}
	contractDir := f.ContractDir()
	if err := os.CopyFS(contractDir, refemu.Contract); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(f.CredsFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := kit.New(refemu.Contract, kit.WithCredsFile(f.CredsFile()), kit.WithLog(func(string) {}))
	if err != nil {
		t.Fatal(err)
	}
	register, err := handlers.With(handlers.None)
	if err != nil {
		t.Fatal(err)
	}
	register(s)
	emulator := s.HTTP().Handler
	f.emulator = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.died.Load() {
			panic(http.ErrAbortHandler)
		}
		emulator.ServeHTTP(w, r)
	}))
	t.Cleanup(f.emulator.Close)
	f.api = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.api.Close)
	for _, tool := range []string{"goreleaser", "opa", "gooci"} {
		f.tool(tool, `echo "$0 $*"`)
	}
	t.Cleanup(func() { _, _ = f.StopProxy(context.Background()) })
	return f
}

// tool puts a shell script in the place of a build tool.
func (f *fake) tool(name, script string) {
	f.t.Helper()
	file := filepath.Join(f.dir, "tools", name)
	if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, []byte("#!/bin/sh\n"+script+"\n"), 0o755)); err != nil {
		f.t.Fatal(err)
	}
	f.tools[name] = file
}

func (f *fake) options(t *testing.T) Options {
	o := options(t)
	o.Stack, o.API, o.EmulatorAdmin = f, f.api.URL, cmp.Or(f.admin, f.emulator.URL+"/_emu")
	o.Registry = "localhost:50000"
	o.AgentAPI, o.AgentRegistry = at("http://api:8080"), at("localhost:5000")
	o.Secrets = func() []string { return []string{agentSecret} }
	return o
}

// at is an address of the stack for the agent.
func at(address string) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return address, nil }
}

func (f *fake) Fresh(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fresh++
	f.records = nil
	return nil
}
func (f *fake) Token(context.Context) (string, error) { return "the-token-of-the-admin", nil }
func (f *fake) ContractDir() string                   { return filepath.Join(f.dir, "contract") }
func (f *fake) CredsFile() string                     { return filepath.Join(f.dir, "creds", "creds.json") }

func (f *fake) Tool(name string) (string, error) {
	if f.tools[name] == "" {
		return "", errors.New("there is no " + name)
	}
	return f.tools[name], nil
}

// fixed tells whether the plugin has the vendor's address in its code, and no setting for it.
func (f *fake) fixed() bool { return strings.HasPrefix(f.fault, "fixed-address") }

func (f *fake) AgentVariables(mode string) (map[string]string, error) {
	f.asked = append(f.asked, mode)
	c, err := proxy.ReadCredentials(f.CredsFile())
	if err != nil {
		return nil, err
	}
	return map[string]string{"EMU_URL": "http://proxy:18080/", "EMU_TOKEN": c.Token, "EMU_APP_ID": fmt.Sprint(c.App.ID), "EMU_INSTALLATION_ID": fmt.Sprint(c.App.InstallationID), "EMU_APP_KEY_FILE": c.KeyFile}, nil
}

func (f *fake) caFile() string { return filepath.Join(f.dir, "ca.pem") }

func (f *fake) StartProxy(ctx context.Context, name, mode string) error {
	if _, err := f.StopProxy(ctx); err != nil {
		return err
	}
	folder, err := contract.Open(os.DirFS(f.ContractDir()))
	if err != nil {
		return err
	}
	creds, err := proxy.ReadCredentials(f.CredsFile())
	if err != nil {
		return err
	}
	f.name, f.reports = name, filepath.Join(f.dir, "reports", name)
	f.names, f.modes = append(f.names, name), append(f.modes, mode)
	if f.writer, err = report.New(f.reports, report.Options{Scope: folder.Scope, Config: folder.Config, SignIn: folder.SignIn, FailOn: "bar"}); err != nil {
		return err
	}
	f.proxy, err = proxy.Start(ctx, proxy.Options{Folder: folder, Report: f.writer, Upstream: f.emulator.URL, Credentials: creds, Mode: mode, Listen: "127.0.0.1:0", Forward: "127.0.0.1:0", CAFile: f.caFile()})
	return err
}

func (f *fake) StopProxy(ctx context.Context) (string, error) {
	if f.proxy == nil {
		return "", nil
	}
	p := f.proxy
	f.proxy = nil
	if f.fault == "proxy-dies" {
		_ = errors.Join(p.Close(ctx), f.writer.Close())
		return "", errors.New("the proxy left no reports")
	}
	return f.reports, errors.Join(p.Close(ctx), f.writer.Close())
}

// RunAgent plays the agent with the plugin and the policies of testdata.
func (f *fake) RunAgent(ctx context.Context, configFile string, log io.Writer) (int, error) {
	data, err := os.ReadFile(configFile)
	if err != nil {
		return 0, err
	}
	f.runs++
	f.configs = append(f.configs, string(data))
	var config struct {
		Daemon  bool
		API     struct{ URL string }
		Plugins map[string]struct {
			Source   string
			Policies []string
			Config   map[string]string
			Labels   map[string]string
		}
	}
	if err := yaml.Unmarshal(data, &config); err != nil {
		return 0, err
	}
	p := config.Plugins["plugin-reference"]
	_, tag, _ := strings.Cut(p.Source, "localhost:5000/plugin-reference:")
	f.tags = append(f.tags, tag)
	if config.Daemon || config.API.URL != "http://api:8080" || !strings.HasPrefix(tag, "e2e-") || !slices.Equal(p.Policies, []string{"localhost:5000/plugin-reference-policies:" + tag}) {
		return 0, fmt.Errorf("the configuration of the agent is not right: %+v", config)
	}
	f.repeat = strings.HasSuffix(p.Labels[roundLabel], "-repeat")
	_, _ = fmt.Fprintf(log, "[INFO] the agent starts with %s\n", agentSecret)
	switch f.fault {
	case "hangs":
		<-ctx.Done()
		return 0, ctx.Err()
	case "no-registry":
		_, _ = io.WriteString(log, "[ERROR] Error downloading plugins: connection refused\n")
		return 1, nil
	case "does-not-run":
		return 0, errors.New("docker is gone")
	}
	if f.fault == "emulator-dies" {
		f.died.Store(true)
	}
	if f.fault == "past-the-proxy" { // what Go says in a network without a way out
		_, _ = io.WriteString(log, `[ERROR] the evaluation failed: Get "https://api.github.com/orgs/example-org": dial tcp: lookup api.github.com on 192.168.128.1:53: read udp 192.168.128.7:4242->192.168.128.1:53: i/o timeout`+"\n")
		return 1, nil
	}
	if f.fault == "clocks" { // what the relay in the container of the agent says
		_, _ = io.WriteString(log, "[ERROR] the API refused evidence\n"+relay.Behind+" by more than 5s, so it refused evidence that is right\n")
		return 1, nil
	}
	if f.fault == "clocks-that-fit-later" {
		_, _ = io.WriteString(log, relay.Waited+": it refused 4 requests for their time, and took them when they were sent again, after 611 ms at the most\n")
	}
	if f.fault == "no-call" {
		return 0, nil
	}
	c := &client{f: f, ctx: ctx, token: p.Config["token"]}
	if p.Config["app_id"] != "" {
		c.token = c.exchange(p.Config)
	}
	f.collect(c, p.Labels)
	if c.err != nil {
		_, _ = fmt.Fprintf(log, "[ERROR] the evaluation failed: %v with the token %s\n", c.err, c.token)
		return 1, nil
	}
	if warning := warnings[f.fault]; warning != "" {
		_, _ = io.WriteString(log, "[WARN] the plugin goes on: error="+strconv.Quote(warning)+"\n")
		return 0, nil
	}
	if f.fault == "error-and-zero" {
		_, _ = io.WriteString(log, "[ERROR] the repositories of example-org could not be listed\n")
		return 0, nil
	}
	if f.fault == "agent-failed" {
		_, _ = io.WriteString(log, "[ERROR] something else went wrong\n")
		return 1, nil
	}
	return 0, nil
}

// client makes requests to the endpoint until one fails.
type client struct {
	f     *fake
	ctx   context.Context
	token string
	err   error
}

func (c *client) do(method, address string, body, out any) http.Header {
	if c.err != nil {
		return nil
	}
	data, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(c.ctx, method, address, bytes.NewReader(data))
	if err != nil {
		c.err = err
		return nil
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "fake")
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body == nil {
		req.Body, req.ContentLength = nil, 0
	} else {
		req.Header.Set("Content-Type", "application/json")
	}
	transport := c.transport()
	defer transport.CloseIdleConnections()
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		c.err = err
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode > 299 {
		c.err = fmt.Errorf("%s: %s", req.URL.Path, resp.Status)
		return nil
	}
	c.err = json.NewDecoder(resp.Body).Decode(out)
	return resp.Header
}

// transport is that of a plugin under the agent: it has the trap as its proxy for all but the endpoint, and trusts the authority
// of the proxy alone.
func (c *client) transport() *http.Transport {
	trap, _ := url.Parse(c.f.proxy.ForwardURL())
	trusted := x509.NewCertPool()
	ca, err := os.ReadFile(c.f.caFile())
	if err != nil || !trusted.AppendCertsFromPEM(ca) {
		c.err = cmp.Or(err, errors.New("the proxy has written no certificate"))
	}
	return &http.Transport{DialContext: offline.Dial, TLSClientConfig: &tls.Config{RootCAs: trusted}, Proxy: func(r *http.Request) (*url.URL, error) {
		if "http://"+r.URL.Host == strings.TrimSuffix(c.f.proxy.URL(), "/") {
			return nil, nil
		}
		return trap, nil
	}}
}

// base is the vendor's address for the plugin.
func (c *client) base() string {
	if c.f.fixed() {
		return "https://api.github.com"
	}
	return strings.TrimSuffix(c.f.proxy.URL(), "/")
}

func (c *client) get(path string, out any) http.Header {
	if !strings.HasPrefix(path, "http") {
		path = c.base() + path
	}
	return c.do(http.MethodGet, path, nil, out)
}

func (c *client) query(query string, variables map[string]any, out any) {
	c.do(http.MethodPost, c.base()+"/graphql", map[string]any{"query": query, "variables": variables}, &struct{ Data any }{out})
}

func (c *client) exchange(config map[string]string) string {
	app, _ := strconv.ParseInt(config["app_id"], 10, 64)
	installation, _ := strconv.ParseInt(config["installation_id"], 10, 64)
	transport, err := ghinstallation.NewKeyFromFile(c.transport(), app, installation, config["private_key_file"])
	if err != nil {
		c.err = err
		return ""
	}
	transport.BaseURL = c.base()
	token, err := transport.Token(c.ctx)
	c.err = err
	return token
}

var nextPage = regexp.MustCompile(`<([^>]+)>; rel="next"`)

func (c *client) pages(path string, follow bool) (all []map[string]any) {
	for path != "" && c.err == nil {
		var page []map[string]any
		m := nextPage.FindStringSubmatch(c.get(path, &page).Get("Link"))
		all, path = append(all, page...), ""
		if m != nil && follow {
			path = m[1]
		}
	}
	return all
}

// collect reads what the plugin in testdata reads, decides as its policies do, and sends the evidence.
func (f *fake) collect(c *client, labels map[string]string) {
	var org struct {
		TwoFactor bool `json:"two_factor_requirement_enabled"`
	}
	c.get("/orgs/example-org", &org)
	size := "2"
	if strings.HasPrefix(f.fault, "large-pages") {
		size = "100"
	}
	follow := f.fault != "large-pages-first-only"
	owners := c.pages("/orgs/example-org/members?per_page="+size+"&role=admin", follow)
	c.pages("/orgs/example-org/teams?per_page="+size, follow && f.fault != "coverage")
	if f.fault != "operation-not-exercised" {
		c.pages("/organizations?per_page="+size, follow)
	}
	const list = `query($login: String!, $after: String) { organization(login: $login) { teams(first: 1) { totalCount } ipAllowListEntries(first: 2, after: $after) { nodes { id } pageInfo { hasNextPage endCursor } } } }`
	named, after := true, any(nil)
	for more := true; more && c.err == nil; {
		var page struct {
			Organization struct {
				Entries struct {
					Nodes    []struct{ ID string }
					PageInfo struct {
						HasNextPage bool
						EndCursor   string
					}
				} `json:"ipAllowListEntries"`
			}
		}
		c.query(strings.Replace(list, "first: 2", "first: "+size, 1), map[string]any{"login": "example-org", "after": after}, &page)
		for _, n := range page.Organization.Entries.Nodes {
			var entry struct{ Node struct{ Name *string } }
			c.query(`query($id: ID!) { node(id: $id) { ... on IpAllowListEntry { name } } }`, map[string]any{"id": n.ID}, &entry)
			named = named && entry.Node.Name != nil
		}
		more, after = page.Organization.Entries.PageInfo.HasNextPage, page.Organization.Entries.PageInfo.EndCursor
	}
	var file struct{ Content string }
	c.get("/repos/example-org/example-app/contents/.github/CODEOWNERS", &file)
	switch f.fault {
	case "gate":
		c.query(list, map[string]any{"login": "nobody", "after": nil}, &struct{}{})
	case "proxy-escape":
		c.get("https://api.github.com/orgs/example-org", &org)
		c.err = nil
	case "fixed-address-and-another":
		c.get("https://uploads.example.com/orgs/example-org", &org)
		c.err = nil
	case "proxy-verdict":
		c.get("/orgs/example-org/hooks", &org)
		c.err = nil
	}
	if c.err != nil {
		return
	}
	if f.fault == "evidence-state" {
		org.TwoFactor = !org.TwoFactor
	}
	content, _ := base64.StdEncoding.DecodeString(file.Content)
	if f.fault == "app-sends-nothing" && labels[runLabel] == "app" {
		return
	}
	send := func(policy string, ok bool, identity map[string]string) {
		if f.fault == "silent-repeat" && f.repeat {
			return
		}
		state, violation := notSatisfied, violationOf[policy]
		if ok {
			state, violation = satisfied, ""
		}
		if f.fault == "evidence-violation" && !ok && policy == "compliance_framework.org_owners_limited" {
			violation = "example-owner"
		}
		if f.fault == "violations-of-more" && !ok && policy == "compliance_framework.org_owners_limited" {
			violation += " example-owner another-owner"
		}
		all := maps.Clone(labels)
		maps.Copy(all, identity)
		all[policyLabel], all["_plugin"] = policy, "plugin-reference"
		uuid := policy + "/" + identity["repository"] + identity["copy"]
		if f.fault == "stream-id-changed" {
			uuid += fmt.Sprint(f.runs)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		at := time.Now()
		if f.fault == "evidence-late" {
			at = at.Add(700 * time.Millisecond)
		}
		f.records = append(f.records, stored{fmt.Sprintf("record-%d", len(f.records)+1), uuid, state, violation, all, at})
	}
	example := map[string]string{"organization": "example-org"}
	if strings.HasPrefix(f.fault, "organization-as-repository") {
		send("compliance_framework.org_two_factor_required", org.TwoFactor, map[string]string{"organization": "example-org", "repository": "example-app"})
	} else if f.fault != "evidence-missing" {
		send("compliance_framework.org_two_factor_required", org.TwoFactor, example)
	}
	send("compliance_framework.org_owners_limited", len(owners) <= 3, example)
	switch f.fault {
	case "evidence-other-subject", "evidence-other-subject-unsaid": // beside the right one
		send("compliance_framework.org_two_factor_required", false, map[string]string{"organization": "example-org", "repository": "example-app"})
	case "evidence-half-a-subject": // of a repository's policy on the organization
		send("compliance_framework.code_owners", true, example)
	case "evidence-of-more":
		send("compliance_framework.unplanned", false, example)
		send("compliance_framework.code_owners", false, map[string]string{"organization": "example-org", "repository": "secret-app"})
		send("compliance_framework.code_owners", false, map[string]string{"organization": "example-org", "repository": "secret-lib"})
	case "evidence-duplicate":
		send("compliance_framework.org_owners_limited", len(owners) <= 3, map[string]string{"organization": "example-org", "copy": "2"})
	case "twice-in-a-stream":
		send("compliance_framework.org_owners_limited", len(owners) <= 3, example)
	}
	if !strings.Contains(f.fault, "without-names") || labels[runLabel] != "app" {
		send("compliance_framework.org_addresses_named", named, example)
	}
	if f.fault != "for-another-subject" {
		send("compliance_framework.code_owners", len(content) > 0, map[string]string{"organization": "example-org", "repository": "example-app"})
	} else {
		send("compliance_framework.code_owners", len(content) > 0, map[string]string{"organization": "example-org", "repository": "another"})
	}
}

// serve plays the API.
func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer the-token-of-the-admin" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var data any
	path := strings.TrimPrefix(r.URL.Path, "/api")
	switch id, isHistory := strings.CutPrefix(path, "/evidence/history/"); {
	case isHistory:
		data = f.evidence(func(s stored) bool { return s.uuid == id }, false)
	case path == "/evidence/search":
		var in struct {
			Filter struct {
				Scope struct {
					Query struct {
						Operator string
						Scopes   []struct {
							Condition struct{ Label, Operator, Value string }
						}
					}
				}
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Filter.Scope.Query.Operator != "and" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		data = f.evidence(func(s stored) bool {
			return !slices.ContainsFunc(in.Filter.Scope.Query.Scopes, func(q struct {
				Condition struct{ Label, Operator, Value string }
			}) bool {
				return s.labels[q.Condition.Label] != q.Condition.Value
			})
		}, true)
	case strings.HasSuffix(path, "/risks"):
		risks := []map[string]string{{"id": "risk"}}
		if f.fault == "risk-missing" && strings.Contains(path, "record-") {
			risks = risks[:0]
		}
		data = risks
	case path == "/admin/subject-templates":
		list := []map[string]any{{"name": "reference-organization", "identity-label-keys": []string{"organization"}}}
		if f.fault != "subject-template-missing" {
			list = append(list, map[string]any{"name": "reference-repository", "identity-label-keys": []string{"repository", "organization"}})
		}
		data = list
	case path == "/admin/risk-templates":
		data = f.riskTemplates()
	case path == "/subjects" && r.URL.Query().Get("kind") == "defined-component":
		list := []map[string]any{{"subject-uuid": "component-organization", "identity": []map[string]string{{"key": "organization", "value": "Example-Org"}}}}
		if f.fault != "component-missing" {
			list = append(list, map[string]any{"subject-uuid": "component-repository", "identity": []map[string]string{{"key": "organization", "value": "example-org"}, {"key": "repository", "value": "example-app"}}})
		}
		data = list
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data, "totalPages": 1})
}

func (f *fake) riskTemplates() []map[string]any {
	template := func(name, id, cwe string) map[string]any {
		return map[string]any{"policy-package": "compliance_framework." + name, "violation-ids": []string{id}, "is-active": true, "threat-ids": []map[string]string{{"system": "https://cwe.mitre.org", "id": cwe}}}
	}
	list := []map[string]any{template("org_two_factor_required", "two_factor_not_required", "CWE-308"), template("org_owners_limited", "too_many_owners", "CWE-250"),
		template("org_addresses_named", "address_without_name", "CWE-1059"), template("code_owners", "no_code_owners", "CWE-1059")}
	switch f.fault {
	case "shared-package":
		list = append(list, template("org_owners_limited", "second_rule", "CWE-250"))
	case "risk-cwe":
		list[0] = template("org_two_factor_required", "two_factor_not_required", "CWE-1")
	case "risk-template-missing":
		list = list[1:]
	case "risk-template-inactive":
		list[0]["is-active"] = false
	}
	return list
}

var violationOf = map[string]string{"compliance_framework.org_two_factor_required": "two_factor_not_required", "compliance_framework.org_owners_limited": "too_many_owners",
	"compliance_framework.org_addresses_named": "address_without_name", "compliance_framework.code_owners": "no_code_owners"}

// subjectsOf says what an evidence belongs to, as the templates of the plugin in testdata have it: by the kind of the subject, and
// not by the labels that two kinds share.
func (f *fake) subjectsOf(s stored) []map[string]string {
	switch {
	case s.labels["repository"] == "example-app" && f.fault != "component-missing":
		return []map[string]string{{"subject-uuid": "component-repository"}}
	case s.labels["repository"] != "" || f.fault == "component-of-another-check" && strings.HasSuffix(s.labels[policyLabel], "org_owners_limited"):
		return []map[string]string{}
	}
	return []map[string]string{{"subject-uuid": "component-organization"}}
}

// evidence gives records as the API does: the newest first, and of a search only the newest of each stream.
func (f *fake) evidence(want func(stored) bool, newest bool) []map[string]any {
	out, seen := []map[string]any{}, map[string]bool{}
	for _, s := range slices.Backward(f.records) {
		if time.Now().Before(s.at) || newest && seen[s.uuid] {
			continue
		}
		seen[s.uuid] = true
		if want(s) {
			labels := []map[string]string{}
			for name, value := range s.labels {
				labels = append(labels, map[string]string{"name": name, "value": value})
			}
			one := map[string]any{"id": s.id, "uuid": s.uuid, "labels": labels, "end": s.at, "status": map[string]string{"state": s.state}, "props": []map[string]string{}}
			if s.violation != "" {
				props := []map[string]string{}
				for id := range strings.FieldsSeq(s.violation) {
					props = append(props, map[string]string{"name": violationProp, "value": id})
				}
				one["props"] = props
			}
			if newest && !strings.HasSuffix(f.fault, "-unsaid") { // the history does not have them
				one["subject-references"] = f.subjectsOf(s)
			}
			out = append(out, one)
		}
	}
	return out
}

// logs gives every file of a run that a person reads.
func logs(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(name)
		rel, _ := filepath.Rel(dir, name)
		out[rel] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func kinds(r *contract.E2EReport) []string {
	var out []string
	for _, f := range r.Failures {
		kind := f.Kind + cmp.Or(map[bool]string{true: "/" + f.Reason}[f.Reason != ""], "")
		if !slices.Contains(out, kind) {
			out = append(out, kind)
		}
	}
	slices.Sort(out)
	return out
}

// failing is an API that is there and does not work.
type failing struct{}

func (failing) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusInternalServerError)
}
