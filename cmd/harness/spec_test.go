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
	w := web{older: exampleSpec, newer: strings.Replace(exampleSpec, `"200"`, `"201"`, 1), "https://example.com/broken.json": "{", "https://example.com/LICENSE": exampleLicence}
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
		{[]string{"--from", lock, "--to", newer, "--scope", scope}, 1, "a/get: status-removed 200 (breaking)\na/get: status-added 201\n"},
		{[]string{"--from", lock, "--to", newer, "--scope", scope, "--json"}, 1, `"change": "status-removed"`},
		{[]string{"--from", lock, "--to", newer}, 0, ""},
		{[]string{"--from", lock, "--to", older, "--scope", scope, "--json"}, 0, `"changed": false`},
		{[]string{"--from", lock, "--to", older, "--spec", "graphql"}, 2, `has 1 specifications and none is "graphql": give --spec`},
		{[]string{"--from", lock, "--to", "https://example.com/3.json"}, 3, "connection refused"},
		{[]string{"--from", lock, "--to", "https://example.com/broken.json"}, 3, "the newer version: the specification cannot be read"},
		{[]string{"--from", lock, "--to", newer, "--scope", "../../contract/testdata/good/scope.json", "--spec", "rest"}, 2, "orgs/get is not in the specification"},
		{[]string{"--from", older}, 2, "--to is required"},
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
