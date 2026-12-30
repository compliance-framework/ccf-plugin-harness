// Command plugin is a small CCF plugin for the example of `harness policy check`, and for its tests. It reads some
// organizations and gives each of them to every policy.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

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
}

func (p *plugin) Configure(req *proto.ConfigureRequest) (*proto.ConfigureResponse, error) {
	p.config = req.GetConfig()
	if data := req.GetPolicyData(); data != nil {
		p.data = data.AsMap()
	}
	return &proto.ConfigureResponse{}, nil
}

func (p *plugin) Init(req *proto.InitRequest, api runner.ApiHelper) (*proto.InitResponse, error) {
	return runner.InitWithSubjectsAndRisksFromPolicies(context.Background(), p.log, req, api, nil)
}

func (p *plugin) Eval(req *proto.EvalRequest, api runner.ApiHelper) (*proto.EvalResponse, error) {
	for name := range strings.SplitSeq(p.config["organizations"], ",") {
		if name == "" {
			continue
		}
		p.log.Debug("reading an organization", "organization", name) // the harness sees by it that the plugin writes at debug
		if err := p.organization(context.Background(), name, req.GetPolicyPaths(), api); err != nil {
			p.log.Error("an organization cannot be evaluated", "error", err)
			return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, err
		}
	}
	return &proto.EvalResponse{Status: proto.ExecutionStatus_SUCCESS}, nil
}

func (p *plugin) organization(ctx context.Context, name string, policies []string, api runner.ApiHelper) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(p.config["base_url"], "/")+"/orgs/"+url.PathEscape(name), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+p.config["token"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", name, resp.Status)
	}
	var settings map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&settings); err != nil {
		return err
	}
	labels := map[string]string{"type": "organization", "organization": name}
	actors := []*proto.OriginActor{{Title: "Example plugin", Type: "tool"}}
	processor := policymanager.NewPolicyProcessor(p.log, labels, nil, nil, nil, actors, nil, p.data)
	for _, path := range policies {
		evidence, err := processor.GenerateResults(ctx, path, map[string]any{"updated_at": settings["updated_at"], "archived_at": settings["archived_at"]})
		if err != nil {
			return err
		}
		if err := api.CreateEvidence(ctx, evidence); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	log := hclog.New(&hclog.LoggerOptions{Name: "plugin-example", Level: hclog.Debug, JSONFormat: true})
	goplugin.Serve(&goplugin.ServeConfig{
		HandshakeConfig: runner.HandshakeConfig,
		Plugins:         map[string]goplugin.Plugin{"runner": &runner.RunnerV2GRPCPlugin{Impl: &plugin{log: log}}},
		GRPCServer:      goplugin.DefaultGRPCServer,
	})
}
