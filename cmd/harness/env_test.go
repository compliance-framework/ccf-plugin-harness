package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	environments "github.com/compliance-framework/ccf-plugin-harness/env"
)

func TestEnvCommands(t *testing.T) {
	root := t.TempDir()
	t.Setenv("PATH", t.TempDir()) // no docker, no gh, no go
	task := []string{"FACTORY_VERSION_PLUGIN=plugin-x", "FACTORY_VERSION_PLUGIN_COMMIT=HEAD", "FACTORY_VERSION_EMULATOR=image", "FACTORY_VERSION_API=1.2.3", "FACTORY_VERSION_AGENT=1.2.3", "FACTORY_VERSION_HARNESS=1.2.3"}
	for name, tc := range map[string]struct {
		args, environ []string
		code          int
		want          string
	}{
		"no Environment":                  {[]string{"up", "--root", root}, task, exitUsage, "name the Environment: emulated or ccf-e2e"},
		"another one":                     {[]string{"up", "x", "--root", root}, task, exitUsage, "the Environment is emulated or ccf-e2e"},
		"the components of a task":        {[]string{"up", "emulated", "--root", root}, task, exitInfra, "docker is not installed"},
		"the same for the stack":          {[]string{"up", "ccf-e2e", "--root", root}, task, exitInfra, "docker is not installed"},
		"without them":                    {[]string{"up", "emulated", "--root", root}, nil, exitUsage, "--plugin must be"},
		"a flag goes before a component":  {[]string{"up", "emulated", "--root", root, "--commit", "a..b"}, task, exitUsage, "--commit must be"},
		"a component that is wrong":       {[]string{"up", "emulated", "--root", root}, append(task, "FACTORY_VERSION_EMULATOR=other"), exitUsage, "--emulator is image, source or none"},
		"a level that is none":            {[]string{"up", "emulated", "--root", root, "--log-level", "loud"}, task, exitUsage, ""},
		"reload before up":                {[]string{"reload", "--root", root}, nil, exitUsage, "nothing is up"},
		"down before up":                  {[]string{"down", "--root", root}, nil, 0, "so nothing is stopped"},
		"an empty root":                   {[]string{"down", "--root", ""}, nil, exitUsage, "--root is required"},
		"a root that docker cannot mount": {[]string{"down", "--root", "a,b"}, nil, exitUsage, "without a comma"},
	} {
		var stderr bytes.Buffer
		err := run(append([]string{"env"}, tc.args...), env{environ: tc.environ, stdout: &stderr, stderr: &stderr})
		text := stderr.String()
		if err != nil {
			text += err.Error()
		}
		if exitCode(err) != tc.code || !strings.Contains(text, tc.want) {
			t.Errorf("%s: %d, %s", name, exitCode(err), text)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "emu")); err == nil {
		t.Error("something was written")
	}
}

func TestReleaseOf(t *testing.T) {
	for _, tc := range [][3]string{{"v1.2.3", "", "v1.2.3"}, {"v1.2.3-rc1", "", "v1.2.3-rc1"}, {"v0.0.0-20261228120000-1f4af1d6aaaa", "", ""}, {"v1.2.3+dirty", "", ""}, {"dev", "", ""}, {"v1.2.3", "main-1f4af1d", "main-1f4af1d"}} {
		if got := releaseOf(tc[0], tc[1]); got != tc[2] {
			t.Errorf("%v: got %q", tc, got)
		}
	}
}

// The hint is for the address of an Environment's emulator only.
func TestStandsIn(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"state":"emulator-does-not-build"}`))
	}))
	defer server.Close()
	if got := standsIn(t.Context(), "http://127.0.0.1:18090/", server.URL); !strings.Contains(got, "emulator-does-not-build") {
		t.Errorf("got %q", got)
	}
	if got := standsIn(t.Context(), "http://127.0.0.1:18091", server.URL); got != "" {
		t.Errorf("another emulator: %q", got)
	}
}

// The command finds the API at the address of the relay, whatever its variables say of a proxy.
func TestEnvWaitWithARelay(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("the API has " + r.URL.Path)) }))
	defer api.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := environments.Put(bytes.NewReader(make([]byte, 1024)), dir); err != nil { // an empty tar
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(append([]string{"env", "wait", "--relay=" + listen + "=" + api.URL, dir}, client(t, "get", "http://"+listen+"/api/x", "")...), env{stdout: &out, stderr: &out}); err != nil || out.String() != "200 the API has /api/x" {
		t.Errorf("%v: %s", err, out.String())
	}
	if err := run([]string{"env", "wait", "--relay=" + listen, dir, "true"}, env{stdout: &out, stderr: &out}); exitCode(err) != exitInfra || !strings.Contains(err.Error(), "the relay needs http://HOST:PORT") {
		t.Errorf("without an API: %v", err)
	}
}
