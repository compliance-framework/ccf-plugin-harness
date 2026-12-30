package docs

import (
	"context"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
)

// The commands of the docs inherit it, so they reach no other machine either.
func TestMain(m *testing.M) { offline.Main(m) }

const root = "../.."

func TestTheFormatsAreCurrent(t *testing.T) {
	want, err := Formats()
	if err != nil {
		t.Fatal(err)
	}
	there, err := os.ReadDir(filepath.Join(root, "docs/formats"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range there {
		if _, ok := want[file.Name()]; !ok {
			t.Errorf("docs/formats/%s is of no format: run go generate ./...", file.Name())
		}
	}
	for name, page := range want {
		if got, err := os.ReadFile(filepath.Join(root, "docs/formats", name)); err != nil || string(got) != string(page) {
			t.Errorf("docs/formats/%s is not current: run go generate ./...", name)
		}
	}
}

// pages are README.md and every page under docs/, by their path from the root.
func pages(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	read := func(path string) {
		data, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		out[path] = string(data)
	}
	read("README.md")
	err := filepath.WalkDir(filepath.Join(root, "docs"), func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".md") {
			short, relErr := filepath.Rel(root, path)
			if relErr != nil {
				return relErr
			}
			read(filepath.ToSlash(short))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

var (
	fence   = regexp.MustCompile("(?ms)^```([^\n]*)\n(.*?)^```$")
	link    = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	heading = regexp.MustCompile(`(?m)^#{1,6} +(.+)$`)
	noSlug  = regexp.MustCompile(`[^\p{L}\p{N} _-]`)
)

// anchors are the names that GitHub gives to the headings of a page.
func anchors(page string) map[string]bool {
	out := map[string]bool{}
	for _, m := range heading.FindAllStringSubmatch(fence.ReplaceAllString(page, ""), -1) {
		slug := strings.ReplaceAll(noSlug.ReplaceAllString(strings.ToLower(m[1]), ""), " ", "-")
		for name, n := slug, 1; ; n++ {
			if !out[name] {
				out[name] = true
				break
			}
			name = fmt.Sprintf("%s-%d", slug, n)
		}
	}
	return out
}

func TestTheLinksOfTheDocs(t *testing.T) {
	all := pages(t)
	linked := map[string]bool{}
	for from, page := range all {
		for _, m := range link.FindAllStringSubmatch(fence.ReplaceAllString(page, ""), -1) {
			if strings.Contains(m[1], "://") {
				continue
			}
			file, anchor, _ := strings.Cut(m[1], "#")
			target := from
			if file != "" {
				target = filepath.ToSlash(filepath.Join(filepath.Dir(from), file))
			}
			if from == "README.md" {
				linked[target] = true
			}
			if _, err := os.Stat(filepath.Join(root, target)); err != nil {
				t.Errorf("%s links to %s, which is not there", from, m[1])
			} else if anchor != "" && !anchors(all[target])[anchor] {
				t.Errorf("%s links to %s, and %s has no such heading", from, m[1], target)
			}
		}
	}
	for page := range all {
		if filepath.Dir(page) == "docs" && !linked[page] {
			t.Errorf("README.md has no link to %s", page)
		}
	}
}

// A block of commands that begins with ```sh test is run, all of a page in one shell, in a copy of this
// checkout. Each line of a block that begins with ```text output has to be in what the commands before
// it wrote; a line that is ... stands for any others. The ports of the examples are replaced by free ones.
func TestTheCommandsOfTheDocs(t *testing.T) {
	if testing.Short() {
		t.Skip("it builds the programs")
	}
	ran := 0
	for name, page := range pages(t) {
		script, want := commands(page)
		if script == "" {
			if len(want) > 0 {
				t.Errorf("%s has an output and no command before it", name)
			}
			continue
		}
		ran++
		t.Run(name, func(t *testing.T) {
			out, err := shell(t, freePorts(t, script), checkout(t))
			if err != nil {
				t.Errorf("%v", err)
			}
			for _, line := range want {
				if !strings.Contains(out, line) {
					t.Errorf("no line has %q", line)
				}
			}
			if t.Failed() {
				t.Logf("the commands wrote:\n%s", out)
			}
		})
	}
	if ran == 0 {
		t.Error("no page has a command that is tested")
	}
}

func commands(page string) (script string, output []string) {
	for _, m := range fence.FindAllStringSubmatch(page, -1) {
		switch m[1] {
		case "sh test":
			script += m[2]
		case "text output":
			for line := range strings.Lines(m[2]) {
				if line = strings.TrimSpace(line); line != "" && line != "..." {
					output = append(output, line)
				}
			}
		}
	}
	return script, output
}

func freePorts(t *testing.T, script string) string {
	t.Helper()
	for _, port := range []string{"18080", "18081", "18090"} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close() // after the last one, so that no two are the same
		_, free, err := net.SplitHostPort(l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		script = strings.ReplaceAll(script, "127.0.0.1:"+port, "127.0.0.1:"+free)
	}
	return script
}

// checkout copies the files that git has or would take, so that the commands change nothing here.
func checkout(t *testing.T) string {
	t.Helper()
	list, err := exec.CommandContext(t.Context(), "git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").Output()
	if err != nil {
		t.Skipf("not a git checkout: %v", err)
	}
	dir := t.TempDir()
	for name := range strings.SplitSeq(strings.TrimSuffix(string(list), "\x00"), "\x00") {
		data, err := os.ReadFile(filepath.Join(root, name))
		if os.IsNotExist(err) { // deleted and not committed
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// shell runs the script, and ends whatever it left behind.
func shell(t *testing.T, script, dir string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-euo", "pipefail", "-c", script)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // an emulator in the background
	}
	return string(out), err
}

func TestCommands(t *testing.T) {
	script, output := commands("a\n```sh\nno\n```\n```sh test\none\n```\n```text output\n  first\n...\nlast\n```\n```sh test\ntwo\n```\n")
	if script != "one\ntwo\n" || strings.Join(output, ",") != "first,last" {
		t.Errorf("got %q and %q", script, output)
	}
}

// A table is of use only when it says of every field what it does. The text is the doc tag of the Go type.
func TestEveryFieldHasAMeaning(t *testing.T) {
	all, err := Formats()
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile("(?m)^\\| `([^`]+)` \\|.*\\|  \\|$")
	for name, page := range all {
		for _, m := range row.FindAllStringSubmatch(string(page), -1) {
			t.Errorf("%s: %s has no doc tag in contract/", name, m[1])
		}
	}
}
