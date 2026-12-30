package env

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The setup scripts take the programs out of the image of the version that the task names, and start their Environment.
func TestScripts(t *testing.T) {
	for _, mode := range []string{Emulated, CCFE2E} {
		log := filepath.Join(t.TempDir(), "log")
		note := func(name, more string) string { return `echo "` + name + ` $*" >> ` + log + "\n" + more }
		sys := commands(t, map[string]string{"docker": note("docker", `[ "$1" = create ] && echo made; exit 0`), "sudo": note("sudo", ""), "harness": note("harness", "")})
		script := func(version string) (string, error) {
			_ = os.Remove(log)
			cmd := exec.CommandContext(t.Context(), "bash", mode+".sh")
			cmd.Env = append(sys.Environ, "FACTORY_VERSION_HARNESS="+version)
			said, err := cmd.CombinedOutput()
			did, _ := os.ReadFile(log)
			return string(did) + string(said), err
		}
		got, err := script("1.2.3")
		want := []string{"docker create ghcr.io/compliance-framework/ccf-plugin-harness:1.2.3", "sudo docker cp made:/harness /usr/local/bin/harness\n", "sudo docker cp made:/harness-policy /usr/local/bin/harness-policy\n",
			"sudo docker cp made:/tools/opa /usr/local/bin/opa", "sudo docker cp made:/tools/goreleaser /usr/local/bin/goreleaser", "sudo docker cp made:/tools/gooci /usr/local/bin/gooci",
			"harness env up " + mode + "\n", "docker rm made"}
		for _, line := range want {
			if !strings.Contains(got, line) {
				t.Errorf("%s: %s is missing in\n%s", mode, line, got)
			}
		}
		if err != nil {
			t.Errorf("%s: %v", mode, err)
		}
		for _, version := range []string{"", "1.2.3 --privileged", "1;id"} {
			if got, err := script(version); err == nil || strings.Contains(got, "docker") {
				t.Errorf("%s: the version %q: %v\n%s", mode, version, err, got)
			}
		}
		if data, err := os.ReadFile(mode + ".sh"); err != nil || len(data) > 64<<10 {
			t.Errorf("%s.sh is larger than an Environment takes: %v", mode, err)
		}
	}
}
