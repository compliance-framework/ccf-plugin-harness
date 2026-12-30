package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

type web map[string]string

func (w web) RoundTrip(req *http.Request) (*http.Response, error) {
	text, ok := w[req.URL.String()]
	if !ok {
		return nil, errors.New("connection refused")
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Request: req, Body: io.NopCloser(strings.NewReader(text))}, nil
}

const exampleSpec = `{"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {
 "/a": {"get": {"operationId": "a/get", "responses": {"200": {"description": "ok"}}}}},
 "components": {"schemas": {"error": {"type": "object"}}}}`

const exampleLicence = "Permission is hereby granted, free of charge, to any person obtaining a copy. The above copyright notice and this permission notice shall be included. " +
	"In no event shall the authors or copyright holders be liable"

func specFolder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{
		"harness.yaml": `{apiVersion: harness.ccf.dev/v1alpha1, kind: HarnessConfig, routes: [{spec: rest, hosts: [api.example.com], prefix: /}],
 errorEnvelope: {schema: "#/components/schemas/error", template: {message: "{{.Message}}"}}, requiredResponseHeaders: [], undeclaredParams: []}`,
		"scope.json": `{"apiVersion": "harness.ccf.dev/v1alpha1", "kind": "EmulatorScope", "plugin": "plugin-x",
 "manifest": {"commit": "` + strings.Repeat("0", 40) + `", "sha256": "` + strings.Repeat("0", 64) + `"},
 "operations": [{"id": "a/get", "spec": "rest", "use": "read", "docs": "https://example.com", "pagination": "none", "errors": []}],
 "requests": {}, "auth": ["pat"], "faults": []}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestSpecCommands(t *testing.T) {
	t.Parallel()
	dir := specFolder(t)
	pin := []string{"spec", "pin", "--dir", dir, "--spec", "rest", "--url", "https://example.com/1.json", "--version", "1", "--licence-text", "https://example.com/LICENSE", "--licence", "MIT"}
	online := web{"https://example.com/1.json": exampleSpec, "https://example.com/LICENSE": exampleLicence}
	step := func(code int, stderr string, w web, args ...string) {
		t.Helper()
		var out, errs bytes.Buffer
		err := run(args, env{stdout: &out, stderr: &errs, transport: w})
		if err != nil {
			errs.WriteString(err.Error())
		}
		if got := exitCode(err); got != code || !strings.Contains(errs.String(), stderr) {
			t.Errorf("%v: exit code %d and %q, want %d and %q", args[:2], got, errs.String(), code, stderr)
		}
	}
	step(2, "spec.lock", online, "spec", "verify", "--dir", dir)
	step(2, "--dir is required", online, "spec", "verify")
	step(2, "--licence is required", online, pin[:len(pin)-2]...)
	step(3, "connection refused", web{}, pin...)
	step(1, "was asked for", online, append(slices.Clone(pin), "--sha256", strings.Repeat("0", 64))...)
	step(0, "the lock does not say where the licence MIT is stated", online, append(slices.Clone(pin), "--sha256", contract.Sum([]byte(online["https://example.com/1.json"])))...)
	step(0, "", web{}, "spec", "verify", "--dir", dir)
	step(0, "", online, "spec", "verify", "--dir", dir, "--upstream")
	step(3, "connection refused", web{}, "spec", "verify", "--dir", dir, "--upstream")
	step(0, "", web{}, "spec", "fetch", "--dir", dir)
	step(0, "", online, "spec", "latest", "--url", "https://example.com/1.json")
	step(3, "connection refused", web{}, "spec", "latest", "--url", "https://example.com/1.json")
	subset := filepath.Join(dir, "spec/rest.json")
	data, err := os.ReadFile(subset)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subset, bytes.Replace(data, []byte("ok"), []byte("OK"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	step(1, "spec/rest.json: has the SHA-256", web{}, "spec", "verify", "--dir", dir)
	step(1, "spec/rest.json: has the SHA-256", online, "spec", "verify", "--dir", dir, "--upstream")
}

func TestSpecDiffCommand(t *testing.T) {
	dir := specFolder(t)
	lock := filepath.Join(dir, "spec.lock")
	const older, newer = "https://example.com/1.json", "https://example.com/2.json"
	w := web{older: exampleSpec, newer: strings.Replace(exampleSpec, `"200"`, `"201"`, 1), "https://example.com/broken.json": "{",
		"https://example.com/1.graphql": "type Query { a: Int }", "https://example.com/2.graphql": "type Query { a: Int, b: Int }", "https://example.com/LICENSE": exampleLicence}
	call := func(args ...string) (int, string) {
		var out, errs bytes.Buffer
		err := run(args, env{stdout: &out, stderr: &errs, transport: w})
		if err != nil {
			errs.WriteString(err.Error())
		}
		return exitCode(err), out.String() + errs.String()
	}
	if code, text := call("spec", "pin", "--dir", dir, "--spec", "rest", "--url", older, "--version", "1", "--licence", "MIT", "--licence-text", "https://example.com/LICENSE"); code != 0 {
		t.Fatal(text)
	}
	scope := filepath.Join(dir, "scope.json")
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--from", lock, "--to", newer, "--scope", scope}, 1, "compared: the operations of the scope, and no others\na/get: status-removed 200 (breaking)\na/get: status-added 201\n"},
		{[]string{"--from", lock, "--to", newer, "--scope", scope, "--json"}, 1, `"change": "status-removed"`},
		{[]string{"--from", lock, "--to", newer}, 1, "compared: every operation that both versions have\na/get: status-removed 200 (breaking)\na/get: status-added 201\n"},
		{[]string{"--from", lock, "--to", newer, "--json"}, 1, "\"scoped\": [],\n  \"unscoped\": [\n"},
		{[]string{"--from", lock, "--to", older}, 0, "compared: every operation that both versions have\n"},
		{[]string{"--from", lock, "--to", older, "--scope", scope, "--json"}, 0, "\"compared\": \"scope\",\n  \"changed\": false,\n  \"scoped\": [],\n  \"added\": [],\n  \"removed\": []\n}"},
		{[]string{"--from", older, "--to", newer, "--scope", scope, "--spec", "other"}, 1, "compared: every operation that both versions have\na/get: status-removed 200 (breaking)\na/get: status-added 201\nnote: the scope has no operation of this specification, so all"},
		{[]string{"--from", lock, "--to", older, "--spec", "graphql"}, 2, `has 1 specifications and none is "graphql": give --spec`},
		{[]string{"--from", lock, "--to", "https://example.com/3.json"}, 3, "connection refused"},
		{[]string{"--from", lock, "--to", "https://example.com/broken.json"}, 3, "the newer version: the specification cannot be read"},
		{[]string{"--from", lock, "--to", newer, "--scope", "../../contract/testdata/good/scope.json", "--spec", "rest"}, 2, "orgs/get is not in the specification"},
		{[]string{"--from", older}, 2, "--to is required"},
		{[]string{"--from", "https://example.com/1.graphql", "--to", "https://example.com/2.graphql"}, 1, "compared: every operation that both versions have\nadded: Query.b\n"},
		{[]string{"--from", "https://example.com/2.graphql", "--to", "https://example.com/1.graphql"}, 1, "removed: Query.b\n"},
		{[]string{"--from", older, "--to", "https://example.com/1.graphql"}, 3, "has the format graphql, and the older one openapi"},
	} {
		if code, text := call(append([]string{"spec", "diff"}, tc.args...)...); code != tc.code || !strings.Contains(text, tc.want) {
			t.Errorf("%v: exit code %d and %q, want %d and %q", tc.args, code, text, tc.code, tc.want)
		}
	}
	w[older] += " "
	if code, text := call("spec", "diff", "--from", lock, "--to", newer); code != 3 || !strings.Contains(text, "is not what the lock pins") {
		t.Errorf("another file at the pinned address: %d, %s", code, text)
	}
}

// What the watch does with a service of AWS: find the newest model, whose version is another one now, and compare.
func TestSpecCommandsOnAnAWSModel(t *testing.T) {
	const (
		pages = "https://raw.githubusercontent.com/aws/api-models-aws/"
		older = "/models/sts/service/2011-06-15/sts-2011-06-15.json"
		newer = "/models/sts/service/2026-01-31/sts-2026-01-31.json"
	)
	was, is := strings.Repeat("1", 40), strings.Repeat("2", 40)
	model := func(members, operations string) string {
		return `{"smithy": "2.0", "shapes": {
 "a#S": {"type": "service", "version": "1", "operations": [{"target": "a#get"}` + operations + `], "traits": {"aws.protocols#awsQuery": {}}},
 "a#get": {"type": "operation", "output": {"target": "a#Out"}, "traits": {"smithy.api#documentation": "` + members + `"}},
 "a#more": {"type": "operation"}, "a#Out": {"type": "structure", "members": {` + members + `}}}}`
	}
	scope := filepath.Join(specFolder(t), "scope.json")
	data, err := os.ReadFile(scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scope, bytes.Replace(data, []byte("a/get"), []byte("get"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	w := web{
		"https://api.github.com/repos/aws/api-models-aws/contents/models/sts/service":                                                       `[{"name": "2011-06-15", "type": "dir"}, {"name": "2026-01-31", "type": "dir"}]`,
		"https://api.github.com/repos/aws/api-models-aws/commits?per_page=1&path=models%2Fsts%2Fservice%2F2026-01-31%2Fsts-2026-01-31.json": `[{"sha": "` + is + `"}]`,
		pages + was + older:            model("", ""),
		pages + is + newer:             strings.Replace(model("", `, {"target": "a#more"}`), `"members": {}`, `"members": {"Arn": {"target": "smithy.api#String"}}`, 1),
		"https://example.com/words":    strings.Replace(model("", ""), `documentation": "`, `documentation": "New words`, 1),
		"https://example.com/rules":    strings.Replace(model("", ""), `"aws.protocols#awsQuery": {}`, `"aws.protocols#awsQuery": {}, "smithy.rules#endpointBdd": {}`, 1),
		"https://example.com/smithy-1": strings.Replace(model("", ""), "2.0", "1.0", 1),
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"latest", "--url", pages + "HEAD" + older}, 0, `"url": "` + pages + is + newer + `"`},
		{[]string{"diff", "--from", pages + was + older, "--to", pages + is + newer, "--scope", scope}, 1, "get: response-field-added output/Arn\nadded: more\n"},
		{[]string{"diff", "--from", pages + was + older, "--to", "https://example.com/words", "--scope", scope, "--json"}, 0, `"changed": false`},
		{[]string{"diff", "--from", pages + was + older, "--to", "https://example.com/rules"}, 0, "compared: every operation that both versions have\nnote: the rules that find the host of the service have changed, and they are not compared: smithy.rules#endpointBdd\n"},
		{[]string{"diff", "--from", pages + was + older, "--to", "https://example.com/smithy-1"}, 3, "a Smithy model of version 1.0"},
	} {
		var out, errs bytes.Buffer
		err := run(append([]string{"spec"}, tc.args...), env{stdout: &out, stderr: &errs, transport: w})
		if err != nil {
			errs.WriteString(err.Error())
		}
		if code, text := exitCode(err), out.String()+errs.String(); code != tc.code || !strings.Contains(text, tc.want) {
			t.Errorf("%v: exit code %d and %q, want %d and %q", tc.args, code, text, tc.code, tc.want)
		}
	}
}
