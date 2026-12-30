package policy

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
)

func TestMain(m *testing.M) { offline.Main(m) }

func listen(t *testing.T) *Receiver {
	t.Helper()
	r, err := Listen(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func post(t *testing.T, r *Receiver, path, kind string, body []byte) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, r.URL()+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", kind)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return resp.StatusCode, out
}

func evidenceOf(bundle, input, end string) []byte {
	return fmt.Appendf(nil, `{"uuid": "u", "title": "x", "new-field": {"a": 1}, "labels": {"_policy": "compliance_framework.late", "app": "a"}, "end": %q, "status": {"state": "not-satisfied", "reason": "fail"},
		"props": [{"name": "_violation_id", "value": "y"}, {"name": "other", "value": "z"}, {"name": "_violation_id", "value": "x"}], "policy-artifacts": {"bundle-digest": %q, "input-digest": %q}}`, end, bundle, input)
}

func TestReceiverKeepsWhatTheAgentSends(t *testing.T) {
	r := listen(t)
	large := []byte(`{"blob": "` + strings.Repeat("x", apiLimit) + `"}`)
	digests := make([]string, 0, 3)
	for _, body := range [][]byte{large, []byte("a tar"), large} {
		kind := "application/json"
		if body[0] != '{' {
			kind = "application/vnd.ccf.policy-bundle.v1+tar"
		}
		status, info := post(t, r, "/api/agent/artifacts", kind, body)
		digest, _ := info["digest"].(string)
		if status != http.StatusCreated || !strings.HasPrefix(digest, "sha256:") {
			t.Fatalf("an artifact gives %d with %v", status, info)
		}
		digests = append(digests, digest)
	}
	if status, _ := post(t, r, "/api/agent/artifacts", "application/json", []byte("{")); status != http.StatusBadRequest {
		t.Errorf("an artifact that is no JSON gives %d", status)
	}
	one := evidenceOf(digests[1], digests[0], "2026-01-17T09:00:00.123456789Z")
	for _, body := range [][]byte{
		one, one, // sent again
		evidenceOf(digests[1], digests[0], "2026-01-17T09:00:00.2Z"),         // another evaluation
		[]byte(`{"labels": {"_agent": "x"}, "end": "2026-01-17T09:00:00Z"}`), // the agent's own report
	} {
		if status, _ := post(t, r, "/api/evidence", "application/json", body); status != http.StatusCreated {
			t.Errorf("evidence gives %d", status)
		}
	}
	for _, path := range []string{"/api/agent/risk-templates/batch", "/api/agent/subject-templates/batch", "/api/agent/heartbeat"} {
		if status, _ := post(t, r, path, "application/json", []byte(`{}`)); status != http.StatusCreated {
			t.Errorf("%s gives %d", path, status)
		}
	}
	for range 2 {
		if status, _ := post(t, r, "/api/evidence/batches", "application/json", one); status != http.StatusNotFound {
			t.Errorf("a route that nobody plays gives %d", status)
		}
	}
	c, err := r.Close(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Evidence) != 2 || c.Large != 1 || c.Invalid != 0 || c.Refused != 3 || len(c.Artifacts) != 2 || !slices.Equal(c.Unknown, []string{"POST /api/evidence/batches"}) {
		t.Fatalf("got %d pieces of evidence, %d large, %d invalid, %d refused, %d artifacts and %q", len(c.Evidence), c.Large, c.Invalid, c.Refused, len(c.Artifacts), c.Unknown)
	}
	e := c.Evidence[0]
	if e.Package() != "compliance_framework.late" || e.State != "not-satisfied" || !slices.Equal(e.Violations, []string{"x", "y"}) || e.End.Nanosecond() != 123456789 || !bytes.Equal(c.Artifacts[e.Input], large) || string(c.Artifacts[e.Bundle]) != "a tar" {
		t.Errorf("got %v, %s, %q at %v", e.Labels, e.State, e.Violations, e.End)
	}
}

func TestReceiverHasLimits(t *testing.T) {
	r := listen(t)
	r.most = 10
	for _, tc := range []struct {
		body   string
		status int
	}{{`"123456"`, 201}, {`"abcdef"`, 413}, {`"123456"`, 201}, {`1`, 201}} {
		if status, _ := post(t, r, "/api/agent/artifacts", "application/json", []byte(tc.body)); status != tc.status {
			t.Errorf("%s gives %d, want %d", tc.body, status, tc.status)
		}
	}
	for i := range 25 {
		post(t, r, fmt.Sprintf("/other/%d", i), "application/json", []byte(`{}`))
	}
	if c, err := r.Close(t.Context()); err != nil || len(c.Artifacts) != 2 || len(c.Unknown) != 20 || c.Refused != 26 {
		t.Errorf("got %d artifacts, %d routes and %d refused calls, %v", len(c.Artifacts), len(c.Unknown), c.Refused, err)
	}
}

// Evidence that did not arrive could have been the one that matters.
func TestEvidenceThatDidNotComeWhole(t *testing.T) {
	body := evidenceOf("", "", "2026-01-17T09:00:00Z")
	for name, tc := range map[string]struct {
		sends   func(t *testing.T, r *Receiver)
		invalid int
		pieces  int
	}{
		"cut off": {func(t *testing.T, r *Receiver) { breakOff(t, r, body) }, 1, 0},
		"and again": {func(t *testing.T, r *Receiver) {
			breakOff(t, r, body)
			post(t, r, "/api/evidence", "application/json", body)
		}, 0, 1},
		"another after": {func(t *testing.T, r *Receiver) {
			breakOff(t, r, body)
			post(t, r, "/api/evidence", "application/json", evidenceOf("", "", "2026-01-18T09:00:00Z"))
		}, 1, 1},
		"too large": {func(t *testing.T, r *Receiver) {
			if status, _ := post(t, r, "/api/evidence", "application/json", append(body[:len(body)-1:len(body)-1], `, "x": "`+strings.Repeat("x", maxEvidence)+`"}`...)); status != http.StatusRequestEntityTooLarge {
				t.Errorf("it gives %d", status)
			}
		}, 1, 0},
		"no outcome": {func(t *testing.T, r *Receiver) {
			post(t, r, "/api/evidence", "application/json", bytes.Replace(body, []byte("not-satisfied"), nil, 1))
		}, 1, 0},
		"no time": {func(t *testing.T, r *Receiver) {
			post(t, r, "/api/evidence", "application/json", bytes.Replace(body, []byte(`"end"`), []byte(`"no"`), 1))
		}, 1, 0},
	} {
		r := listen(t)
		tc.sends(t, r)
		if c, err := r.Close(t.Context()); err != nil || c.Invalid != tc.invalid || len(c.Evidence) != tc.pieces {
			t.Errorf("%s: got %d invalid and %d pieces, %v", name, c.Invalid, len(c.Evidence), err)
		}
	}
}

// breakOff sends a part of some evidence, ends its half of the connection, and waits until the receiver has seen that.
func breakOff(t *testing.T, r *Receiver, body []byte) {
	t.Helper()
	parts := strings.SplitN(r.URL(), "/", 4)
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", parts[2])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := fmt.Fprintf(conn, "POST /%s/api/evidence HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s", parts[3], len(body), body[:len(body)-20]); err != nil {
		t.Fatal(err)
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		t.Fatal("no TCP")
	}
	if err := tcp.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatal(err)
	}
}

// Any program on this machine finds the port.
func TestOnlyTheAgentKnowsTheAddress(t *testing.T) {
	r := listen(t)
	parts := strings.SplitN(r.URL(), "/", 4)
	if len(parts[3]) != 32 {
		t.Fatalf("the address is %s", r.URL())
	}
	for _, path := range []string{"", "/x"} {
		resp, err := http.Post("http://"+parts[2]+path+"/api/evidence", "application/json", bytes.NewReader(evidenceOf("", "", "2026-01-17T09:00:00Z")))
		if err != nil {
			t.Fatal(err)
		}
		if _ = resp.Body.Close(); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%q gives %d", path, resp.StatusCode)
		}
	}
	if c, err := r.Close(t.Context()); err != nil || len(c.Evidence) != 0 {
		t.Errorf("got %+v, %v", c, err)
	}
}

func TestReceiverTellsOfEvidenceThatIsNone(t *testing.T) {
	r := listen(t)
	if status, _ := post(t, r, "/api/evidence", "application/json", []byte(`{"end": "yesterday"}`)); status != http.StatusBadRequest {
		t.Errorf("it gives %d", status)
	}
	c, err := r.Close(t.Context())
	if err != nil || c.Invalid != 1 {
		t.Errorf("got %+v, %v", c, err)
	}
}

// The agent has ended, and its last call is still being read.
func TestCloseWaitsForACallUnderWay(t *testing.T) {
	r := listen(t)
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.SplitN(r.URL(), "/", 4)[2])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	body := evidenceOf("", "", "2026-01-17T09:00:00Z")
	// With Expect the server says when it reads the body, so the call is under way for certain.
	if _, err := fmt.Fprintf(conn, "POST /%s/api/evidence HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: %d\r\n\r\n", strings.SplitN(r.URL(), "/", 4)[3], len(body)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, len("HTTP/1.1 100 Continue\r\n\r\n"))); err != nil {
		t.Fatal(err)
	}
	type closed struct {
		c   *Capture
		err error
	}
	closing := make(chan struct{})
	r.server.RegisterOnShutdown(func() { close(closing) })
	done := make(chan closed, 1)
	go func() {
		c, err := r.Close(context.Background())
		done <- closed{c, err}
	}()
	select {
	case <-closing:
	case got := <-done:
		t.Fatalf("it did not wait: %+v, %v", got.c, got.err)
	}
	if _, err := conn.Write(body); err != nil {
		t.Fatal(err)
	}
	if got := <-done; got.err != nil || len(got.c.Evidence) != 1 {
		t.Errorf("got %+v, %v", got.c, got.err)
	}
}

func TestLogCountsWhatWasSkipped(t *testing.T) {
	text := `2026-01-17T09:00:00Z [DEBUG] runner.x.plugin-x: Skipping evidence for policy: policy_file=/a.rego policy_package=compliance_framework.late skip_reason="no team"
2026-01-17T09:00:00Z [DEBUG] runner.x.plugin-x: Skipping evidence for policy: skip_reason="a, b" policy_package="compliance_framework.late" policy_file=/a.rego
2026-01-17T09:00:00Z [INFO]  runner.x: another line: policy_package=compliance_framework.late
` + strings.Repeat("y", maxLine+100) + ` Skipping evidence for policy: policy_package=compliance_framework.hidden
2026-01-17T09:00:00Z [ERROR] runner.x.plugin-x: Failed to evaluate against policy bundle: error="a.rego:3: eval_conflict_error"
2026-01-17T09:00:00Z [DEBUG] Skipping evidence for policy: policy_package=compliance_framework.other`
	for _, size := range []int{7, 4096, len(text)} { // a pipe gives lines in any pieces
		l := &Log{}
		for rest := []byte(text); len(rest) > 0; {
			n := min(size, len(rest))
			if wrote, err := l.Write(rest[:n]); err != nil || wrote != n {
				t.Fatal(wrote, err)
			}
			rest = rest[n:]
		}
		if n := l.Failed(); n != 1 {
			t.Errorf("in pieces of %d a policy failed %d times", size, n)
		}
		if got := l.Skipped(); got["compliance_framework.late"] != 2 || got["compliance_framework.other"] != 1 {
			t.Errorf("in pieces of %d it gives %v", size, got)
		}
	}
}

// A plugin says at debug alone what its policies skip. Whether it writes there is seen by any other line of it, but not by the one
// that every plugin writes when it starts, nor by lines of the agent.
func TestLogKnowsWhetherAPluginWritesAtDebug(t *testing.T) {
	const at = "2026-01-17T09:00:00.000Z "
	for line, want := range map[string]bool{
		at + "[DEBUG] runner.x.plugin-x: fetching: repo=app timestamp=2026-01-17T09:00:00.000Z":                          true,
		at + "[DEBUG] runner.x.plugin-x: 2026-01-17T09:00:00.000Z [DEBUG] plugin: fetching: repo=app":                    true, // of a logger that writes text
		at + "[DEBUG] runner.x.plugin-x: 2026-01-17T09:00:00.000Z [INFO]  plugin: fetching: repo=app":                    false,
		at + "[INFO]  runner.x.plugin-x: fetching: repo=app timestamp=2026-01-17T09:00:00.000Z":                          false,
		at + "[DEBUG] runner.x.plugin-x: plugin address: address=/tmp/p network=unix timestamp=2026-01-17T09:00:00.000Z": false,
		at + "[DEBUG] runner.x: starting plugin: path=/tmp/p":                                                            false,
		at + "[DEBUG] runner.x.plugin-x: something that was printed":                                                     false,
	} {
		l := &Log{}
		if _, err := l.Write([]byte(line + "\n" + at + "[INFO]  agent: done")); err != nil {
			t.Fatal(err)
		}
		if l.Debug() != want {
			t.Errorf("%q gives %v", line, !want)
		}
	}
}

// Only what the plugin itself gave as an error is one. The last lines of the agent are the same for one that crashed.
func TestLogKnowsWhoseTheErrorIs(t *testing.T) {
	const at, last = "2026-01-17T09:00:00.000Z ", "\nUsage:\n  cf agent [flags]\n\n"
	const ended, crashed = at + "[INFO]  runner.x: plugin process exited: plugin=/p id=7\n", at + "[ERROR] runner.x: plugin process exited: plugin=/p id=7 error=\"exit status 2\"\n"
	const killed = at + "[WARN]  runner.x: plugin failed to exit gracefully\n" + at + "[ERROR] runner.x: plugin process exited: plugin=/p id=7 error=\"signal: killed\"\n"
	said := func(text string) string { return "Error: " + text + last + text + "\n" }
	const partly, gone = "rpc error: code = Unknown desc = teams could not be read", "rpc error: code = Unavailable desc = error reading from server: EOF"
	for name, tc := range map[string]struct {
		log  string
		want bool
	}{
		"an error of the plugin":                    {ended + said(partly), true},
		"on several lines":                          {ended + said(partly+"\n"+gone), true},
		"one of the vendor that it passes on":       {ended + said("rpc error: code = Unavailable desc = the depot is closed"), true},
		"one that names a connection of its own":    {ended + said("rpc error: code = Unknown desc = the list: "+gone), true},
		"the agent had to kill the plugin after it": {killed + said(partly), true},
		"a crash":                             {crashed + said(gone), false},
		"a crash after the error":             {crashed + said(partly), false},
		"a plugin that left with exit code 0": {ended + said(gone), false},
		"an error of the agent":               {said("a plugin has no program"), false},
		"no error":                            {ended, false},
		"a plugin that prints such a line":    {at + "[DEBUG] runner.x.plugin-x: Error: " + partly + "\n" + ended, false},
	} {
		l := &Log{}
		if _, err := l.Write([]byte(tc.log)); err != nil {
			t.Fatal(err)
		}
		if l.Returned() != tc.want {
			t.Errorf("%s gives %v", name, !tc.want)
		}
	}
}

func TestArchive(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{"a.rego": "package a\n", "deep/data.json": "{}"} {
		if err := errors.Join(os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755), os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	data, err := Archive(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for r := tar.NewReader(bytes.NewReader(data)); ; {
		h, err := r.Next()
		if err != nil {
			break
		}
		names = append(names, h.Name)
	}
	if !slices.Equal(names, []string{"a.rego", "deep/data.json"}) {
		t.Errorf("the archive has %q", names)
	}
	if data, err := Archive(filepath.Join(dir, "a.rego")); err != nil || string(data) != "package a\n" {
		t.Errorf("a file gives %q, %v", data, err)
	}
	if err := os.Symlink("a.rego", filepath.Join(dir, "b.rego")); err != nil {
		t.Fatal(err)
	}
	if _, err := Archive(dir); err == nil || !strings.Contains(err.Error(), "b.rego is no regular file") {
		t.Errorf("a link gives %v", err)
	}
	if _, err := Archive(filepath.Join(dir, "nothing")); err == nil {
		t.Error("a folder that is not there is taken")
	}
}
