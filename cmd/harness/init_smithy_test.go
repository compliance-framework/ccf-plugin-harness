package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// A plan for a service of AWS gives a folder that agrees with the plan, and nothing in it is left to be looked up but what to store.
func TestInitEmulatorOfAWS(t *testing.T) {
	model, err := os.ReadFile("../../specs/testdata/aws/ecr.json")
	if err != nil {
		t.Fatal(err)
	}
	const docs = `, spec: ecr, use: read, docs: "https://vendor.invalid/docs", errors: [400], pagination: cursor-param }`
	changes := []string{
		"id: rest, format: openapi", "id: ecr, format: smithy", contract.Sum([]byte("")), contract.Sum(model), "{ kind: bearer, configKeys: [token] }", "{ kind: sigv4, configKeys: [] }",
		`{ id: listThings, spec: rest, use: read, docs: "https://vendor.invalid/docs", pagination: none, errors: [] }`, "{ id: DescribeRepositories" + docs, "faults: []", "faults: [rate-limit]",
		`path: "things[].name", type: string, from: [listThings]`, `path: "repositories[].repository_name", type: string, from: [DescribeRepositories]`, `inputs: ["things[].name"]`, `inputs: ["repositories[].repository_name"]`,
	}
	plan, online := smallPlan(t, "", changes...)
	online[vendorRepo+"things.yaml"] = string(model)
	stderr := new(output)
	e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online}
	if err := run([]string{"scope", "check", "--manifest", plan}, e); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	root := pluginRepo(t)
	if err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../.."}, e); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	dir := filepath.Join(root, "emulator")
	config := contents(t, dir)["harness.yaml"]
	for _, want := range []string{`{ spec: "ecr", hosts: ["api.ecr.us-east-1.amazonaws.com"], prefix: "/" }`, `{ name: "repository", schema: "com.amazonaws.ecr#Repository", key: ["repositoryArn"] }`} {
		if !strings.Contains(config, want) {
			t.Errorf("%q is not in %s", want, config)
		}
	}
	for _, no := range []string{"\nerrorEnvelope", "\nrateLimit"} {
		if strings.Contains(config, no) {
			t.Errorf("there is %q in %s", no, config)
		}
	}
	if !strings.Contains(stderr.String(), "the harness does not have a codec for the format smithy yet") {
		t.Errorf("nobody says that it cannot run yet: %s", stderr)
	}
	if err := run([]string{"spec", "verify", "--dir", dir, "--upstream"}, e); err != nil {
		t.Error(err)
	}
}
