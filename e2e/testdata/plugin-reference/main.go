// Command plugin is a small plugin for the tests of `harness e2e run`. It reads an organization and a repository from the
// reference emulator. FAULT, set when it is built, plants a mistake in it.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bradleyfalzon/ghinstallation/v2"
	policymanager "github.com/compliance-framework/agent/policy-manager"
	"github.com/compliance-framework/agent/runner"
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/hashicorp/go-hclog"
	goplugin "github.com/hashicorp/go-plugin"
)

type plugin struct {
	log    hclog.Logger
	config map[string]string
	data   map[string]any
	client *http.Client
	base   string
}

func (p *plugin) Configure(req *proto.ConfigureRequest) (*proto.ConfigureResponse, error) {
	p.config, p.client = req.GetConfig(), http.DefaultClient
	if FAULT == "own-transport" { // it takes no proxy. The address is one for examples, so nobody is asked in an open network either
		dialer := &net.Dialer{Timeout: 2 * time.Second}
		http.DefaultTransport = &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, "192.0.2.1:443")
		}}
	}
	if data := req.GetPolicyData(); data != nil {
		p.data = data.AsMap()
	}
	p.base = strings.TrimSuffix(p.config["base_url"], "/")
	if p.config["token"] != "" {
		return &proto.ConfigureResponse{}, nil
	}
	app, err := strconv.ParseInt(p.config["app_id"], 10, 64)
	if err != nil {
		return nil, errors.New("app_id is no number")
	}
	installation, err := strconv.ParseInt(p.config["installation_id"], 10, 64)
	if err != nil {
		return nil, errors.New("installation_id is no number")
	}
	transport, err := ghinstallation.NewKeyFromFile(http.DefaultTransport, app, installation, p.config["private_key_file"])
	if err != nil {
		return nil, err
	}
	transport.BaseURL = p.base
	p.client = &http.Client{Transport: transport}
	return &proto.ConfigureResponse{}, nil
}

func template(name, title string, labels ...string) *proto.SubjectTemplate {
	t := &proto.SubjectTemplate{Name: name, Type: proto.SubjectType_SUBJECT_TYPE_COMPONENT, TitleTemplate: title, DescriptionTemplate: title, PurposeTemplate: "Something that is monitored",
		IdentityLabelKeys: labels, SelectorLabels: []*proto.SubjectLabelSelector{{Key: "type", Value: strings.TrimPrefix(name, "reference-")}}}
	for _, label := range labels {
		t.LabelSchema = append(t.LabelSchema, &proto.SubjectLabelSchema{Key: label, Description: "The " + label})
	}
	return t
}

func (p *plugin) Init(req *proto.InitRequest, api runner.ApiHelper) (*proto.InitResponse, error) {
	templates := []*proto.SubjectTemplate{template("reference-organization", "Organization {{ .organization }}", "organization")}
	repository := template("reference-repository", "Repository {{ .organization }}/{{ .repository }}", "organization", "repository")
	if FAULT == "component-missing" {
		repository.SelectorLabels[0].Value = "nothing"
	}
	if FAULT != "subject-template-missing" {
		templates = append(templates, repository)
	}
	return runner.InitWithSubjectsAndRisksFromPolicies(context.Background(), p.log, req, api, templates)
}

func (p *plugin) Eval(req *proto.EvalRequest, api runner.ApiHelper) (*proto.EvalResponse, error) {
	ctx := context.Background()
	organization, repository, err := p.collect(ctx)
	if err == nil {
		err = p.evaluate(ctx, req, api, "organization", map[string]string{"organization": p.config["organization"]}, organization)
	}
	if err == nil && FAULT == "evidence-duplicate" {
		err = p.evaluate(ctx, req, api, "organization", map[string]string{"organization": p.config["organization"], "copy": "2"}, organization)
	}
	if err == nil {
		err = p.evaluate(ctx, req, api, "repository", map[string]string{"organization": p.config["organization"], "repository": p.config["repository"]}, repository)
	}
	if err != nil {
		p.log.Error("the evaluation failed", "error", err)
		return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, err
	}
	return &proto.EvalResponse{Status: proto.ExecutionStatus_SUCCESS}, nil
}

// evaluate gives an input to each policy. One for another kind of subject says so with skip_reason.
func (p *plugin) evaluate(ctx context.Context, req *proto.EvalRequest, api runner.ApiHelper, kind string, labels map[string]string, input map[string]any) error {
	labels["type"], input["kind"] = kind, kind
	if FAULT == "stream-id-changed" {
		labels["started"] = time.Now().Format(time.RFC3339Nano)
	}
	id := kind + "/" + labels["organization"] + "/" + labels["repository"]
	subjects := []*proto.Subject{{Type: proto.SubjectType_SUBJECT_TYPE_COMPONENT, Identifier: id}}
	components := []*proto.Component{{Identifier: id, Type: "service", Title: id, Description: id, Purpose: "Something that is monitored"}}
	actors := []*proto.OriginActor{{Title: "Reference plugin", Type: "tool"}}
	processor := policymanager.NewPolicyProcessor(p.log, labels, subjects, components, nil, actors, nil, p.data)
	for _, path := range req.GetPolicyPaths() {
		evidence, err := processor.GenerateResults(ctx, path, input)
		if err != nil {
			return err
		}
		if err := api.CreateEvidence(ctx, evidence); err != nil {
			return err
		}
	}
	return nil
}

func (p *plugin) collect(ctx context.Context) (organization, repository map[string]any, err error) {
	org := "/orgs/" + url.PathEscape(p.config["organization"])
	var settings struct {
		TwoFactor *bool `json:"two_factor_requirement_enabled"`
	}
	if _, err := p.get(ctx, p.base+org, &settings); err != nil {
		return nil, nil, err
	}
	if FAULT == "evidence-state" && settings.TwoFactor != nil {
		*settings.TwoFactor = !*settings.TwoFactor
	}
	if FAULT == "proxy-escape" { // a client that was left at the vendor's address
		_, _ = p.get(ctx, "https://api.github.com"+org, &settings)
	}
	if FAULT == "past-the-proxy" { // a second client, which takes no proxy, and whose error stops nothing. The address is as above
		dialer := &net.Dialer{}
		own := &http.Client{Timeout: time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, "192.0.2.1:443")
		}}}
		if resp, err := own.Get("https://api.github.com" + org); err != nil {
			p.log.Warn("the settings could not be read again", "error", err)
		} else {
			_ = resp.Body.Close()
		}
	}
	members := []map[string]any{}
	for _, role := range []string{"admin", "member"} {
		found, err := pages[map[string]any](ctx, p, org+"/members?per_page=2&role="+role)
		if err != nil {
			return nil, nil, err
		}
		for _, m := range found {
			members = append(members, map[string]any{"login": m["login"], "role": role})
		}
	}
	teams, err := pages[map[string]any](ctx, p, org+"/teams?per_page=2")
	if err != nil {
		return nil, nil, err
	}
	known := false
	if FAULT != "operation-not-exercised" {
		orgs, err := pages[map[string]any](ctx, p, "/organizations?per_page=2")
		if err != nil {
			return nil, nil, err
		}
		for _, o := range orgs {
			known = known || o["login"] == p.config["organization"]
		}
	}
	addresses, err := p.addresses(ctx)
	if err != nil {
		return nil, nil, err
	}
	organization = map[string]any{"settings": map[string]any{"two_factor_requirement_enabled": settings.TwoFactor}, "members": members, "teams": teams, "known": known, "addresses": addresses}

	var file struct {
		Content string `json:"content"`
	}
	repository = map[string]any{}
	_, err = p.get(ctx, p.base+"/repos/"+url.PathEscape(p.config["organization"])+"/"+url.PathEscape(p.config["repository"])+"/contents/.github/CODEOWNERS", &file)
	switch {
	case errors.Is(err, errNotFound):
	case err != nil:
		return nil, nil, err
	default:
		text, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(file.Content, "\n", ""))
		if err != nil {
			return nil, nil, err
		}
		repository["code_owners"] = string(text)
	}
	return organization, repository, nil
}

var (
	errNotFound = errors.New("not found")
	next        = regexp.MustCompile(`<([^>]+)>; rel="next"`)
)

func pages[T any](ctx context.Context, p *plugin, path string) ([]T, error) {
	var all []T
	for address := p.base + path; address != ""; {
		var page []T
		header, err := p.get(ctx, address, &page)
		if err != nil {
			return nil, err
		}
		all = append(all, page...)
		address = ""
		if m := next.FindStringSubmatch(header.Get("Link")); m != nil {
			address = m[1]
		}
	}
	return all, nil
}

func (p *plugin) get(ctx context.Context, address string, out any) (http.Header, error) {
	return p.do(ctx, http.MethodGet, address, nil, out)
}

func (p *plugin) do(ctx context.Context, method, address string, body []byte, out any) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "plugin-reference")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token := p.config["token"]; token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	switch {
	case err != nil:
		return nil, err
	case resp.StatusCode == http.StatusNotFound:
		return nil, errNotFound
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%s %s: %s", method, req.URL.Path, resp.Status)
	}
	return resp.Header, json.Unmarshal(data, out)
}

// addresses reads the allowed addresses in pages, and the name of each by its id.
func (p *plugin) addresses(ctx context.Context) ([]map[string]any, error) {
	const list = `query($login: String!, $after: String) { organization(login: $login) { teams(first: 1) { totalCount } ipAllowListEntries(first: 2, after: $after) { nodes { id allowListValue } pageInfo { hasNextPage endCursor } } } }`
	const one = `query($id: ID!) { node(id: $id) { ... on IpAllowListEntry { name } } }`
	var out []map[string]any
	variables := map[string]any{"login": p.config["organization"], "after": nil}
	for more := true; more; {
		var page struct {
			Organization struct {
				Entries struct {
					Nodes    []struct{ ID, AllowListValue string }
					PageInfo struct {
						HasNextPage bool
						EndCursor   string
					}
				} `json:"ipAllowListEntries"`
			}
		}
		if err := p.query(ctx, list, variables, &page); err != nil {
			return nil, err
		}
		for _, n := range page.Organization.Entries.Nodes {
			var entry struct{ Node struct{ Name *string } }
			if err := p.query(ctx, one, map[string]any{"id": n.ID}, &entry); err != nil {
				return nil, err
			}
			address := map[string]any{"value": n.AllowListValue}
			if entry.Node.Name != nil {
				address["name"] = *entry.Node.Name
			}
			out = append(out, address)
		}
		more, variables["after"] = page.Organization.Entries.PageInfo.HasNextPage, page.Organization.Entries.PageInfo.EndCursor
	}
	if FAULT == "gate" { // an answer with errors, which nobody looks at
		_ = p.query(ctx, list, map[string]any{"login": "nobody", "after": nil}, &struct{}{})
	}
	return out, nil
}

func (p *plugin) query(ctx context.Context, query string, variables map[string]any, out any) error {
	body, err := json.Marshal(map[string]any{"query": query, "variables": variables})
	if err != nil {
		return err
	}
	var answer struct {
		Data   json.RawMessage
		Errors []struct{ Message string }
	}
	if _, err := p.do(ctx, http.MethodPost, p.base+"/graphql", body, &answer); err != nil {
		return err
	}
	if len(answer.Errors) > 0 {
		return errors.New("graphql: " + answer.Errors[0].Message)
	}
	return json.Unmarshal(answer.Data, out)
}

func main() {
	log := hclog.New(&hclog.LoggerOptions{Level: hclog.Debug, JSONFormat: true})
	goplugin.Serve(&goplugin.ServeConfig{HandshakeConfig: runner.HandshakeConfig, GRPCServer: goplugin.DefaultGRPCServer,
		Plugins: map[string]goplugin.Plugin{"runner": &runner.RunnerV2GRPCPlugin{Impl: &plugin{log: log}}}})
}
