package tools

import (
	"archive/tar"
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path"
	"slices"
	"strings"
	"testing"
)

var (
	image    = flag.String("image", "", "an image of the Dockerfile that TestTheImage looks at, with docker")
	platform = flag.String("platform", "", "the platform to run it as, such as linux/amd64; the default is Docker's own")
	release  = flag.String("release", "dev", "the version that `harness version` has to say")
)

// The image has what `harness env` and the end-to-end run take from it, and it runs as any user on a
// read-only file system. It is built before: docker build -t ccf-harness:local .
func TestTheImage(t *testing.T) {
	if *image == "" {
		t.Skip("no -image")
	}
	docker := func(args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "docker", args...)
		var complaint bytes.Buffer
		cmd.Stderr = &complaint
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, complaint.String())
		}
		return out
	}
	onPlatform := func(verb string, args ...string) []byte {
		t.Helper()
		if *platform != "" {
			args = append([]string{"--platform", *platform}, args...)
		}
		return docker(append([]string{verb}, args...)...)
	}

	// The proxy variables of this test process lead nowhere, and docker does not hand them on.
	run := func(program string, args ...string) string {
		t.Helper()
		return string(onPlatform("run", append([]string{"--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp", "--user", "12345:12345", "--entrypoint", program, *image}, args...)...))
	}
	if got := run("/harness", "version"); !strings.HasPrefix(got, "harness "+*release+" (") {
		t.Errorf("harness version says %q, want %s", got, *release)
	}
	if user := strings.TrimSpace(string(docker("inspect", "--format", "{{.Config.User}} {{json .Config.Entrypoint}}", *image))); user != `65532:65532 ["/harness"]` {
		t.Errorf("user and entry point are %s", user)
	}

	list, err := os.ReadFile("../../e2e/stack/tools.yaml")
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := Parse(list)
	if err != nil {
		t.Fatal(err)
	}

	id := strings.TrimSpace(string(onPlatform("create", *image)))
	defer func() { docker("rm", id) }()
	files := map[string]*tar.Header{}
	inside := map[string][]byte{}
	for r := tar.NewReader(bytes.NewReader(docker("export", id))); ; {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		files[strings.TrimPrefix(h.Name, "./")] = h
		if h.Name == "tools.yaml" || h.Name == "licences/README" {
			if inside[h.Name], err = io.ReadAll(r); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !bytes.Equal(inside["tools.yaml"], list) {
		t.Error("/tools.yaml is not that of this checkout")
	}
	if !bytes.Equal(inside["licences/README"], Licences(pinned)) {
		t.Errorf("/licences/README says %q", inside["licences/README"])
	}

	programs := []string{"harness", "harness-policy"}
	texts := []string{"etc/ssl/certs/ca-certificates.crt", "licences/harness", "licences/go/LICENSE", "licences/modules/google.golang.org/grpc/LICENSE"}
	for _, tool := range pinned {
		programs = append(programs, "tools/"+tool.Name)
		if tool.Licence != nil {
			texts = append(texts, "licences/"+tool.Name)
		}
		// Each prints its version somewhere, and gooci only that it runs.
		ask := map[string]string{"opa": "version", "goreleaser": "--version"}[tool.Name]
		if ask == "" {
			run("/tools/"+tool.Name, "--help")
		} else if got := run("/tools/"+tool.Name, ask); !strings.Contains(got, tool.Version) {
			t.Errorf("%s says %q, want %s", tool.Name, got, tool.Version)
		}
	}
	for _, name := range slices.Concat(programs, texts) {
		if h := files[name]; h == nil || h.Size == 0 {
			t.Errorf("/%s is missing or empty", name)
		} else if h.Mode&0o444 != 0o444 {
			t.Errorf("not everybody can read /%s", name)
		}
	}
	for _, name := range programs {
		if h := files[name]; h != nil && h.Mode&0o111 != 0o111 {
			t.Errorf("not everybody can run /%s", name)
		}
	}
	for name := range files {
		if base := path.Base(name); base == "sh" || base == "bash" || base == "busybox" {
			t.Errorf("there is a shell: /%s", name)
		}
	}
}
