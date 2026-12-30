package stack

import (
	"context"
	"debug/buildinfo"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/tools"
)

//go:embed tools.yaml
var toolsFile []byte

// ToolNames are the tools of an end-to-end run.
var ToolNames = []string{"opa", "goreleaser", "gooci"}

// Tools finds the pinned tools for this machine, or gets them.
type Tools struct {
	Engine  Engine
	Environ []string // of the commands
	Dir     string   // where the ones that are missing go
	Image   string   // of the harness, which has them for Linux
	Log     io.Writer
	// CopyOut copies a file out of an image, and knows the name of the container that this takes.
	CopyOut func(ctx context.Context, image, from, to string) error
}

// Get gives the path of each tool. One on the PATH is taken when it has the pinned version. Otherwise it comes out of the
// image, or is built with go where the programs of the image do not run.
func (t Tools) Get(ctx context.Context, names ...string) (map[string]string, error) {
	pinned, err := tools.Parse(toolsFile)
	if err != nil {
		return nil, fmt.Errorf("tools.yaml: %w", err)
	}
	out := map[string]string{}
	for _, tool := range pinned {
		if !slices.Contains(names, tool.Name) {
			continue
		}
		if out[tool.Name], err = t.get(ctx, tool); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (t Tools) get(ctx context.Context, tool tools.Tool) (string, error) {
	if found, err := exec.LookPath(tool.Name); err == nil && t.hasVersion(ctx, found, tool.Version) {
		return filepath.Abs(found)
	}
	dir := filepath.Join(t.Dir, tool.Name+"-"+tool.Version)
	program := filepath.Join(dir, tool.Name)
	if _, err := os.Stat(program); err == nil {
		return program, nil // it gets this name only when it is whole
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	var why error
	if runtime.GOOS == "linux" && t.Image != "" && t.Engine.HasImage(ctx, t.Image) {
		if why = t.fromImage(ctx, tool.Name, program); why == nil {
			return program, nil
		}
	}
	if err := t.build(ctx, tool, dir); err != nil {
		return "", infraf("%s %s is not on the PATH, and it could not be installed: %w", tool.Name, tool.Version, errors.Join(why, err))
	}
	return program, nil
}

// hasVersion asks a program for its version, in the ways that the three tools know, and then its build information.
func (t Tools) hasVersion(ctx context.Context, program, version string) bool {
	if info, err := buildinfo.ReadFile(program); err == nil && info.Main.Version == "v"+version {
		return true
	}
	whole := regexp.MustCompile(`(^|[^0-9.])v?` + regexp.QuoteMeta(version) + `($|[^0-9A-Za-z.-])`)
	for _, ask := range []string{"version", "--version"} {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		cmd := exec.CommandContext(ctx, program, ask)
		cmd.Env = t.Environ
		out, err := cmd.Output()
		cancel()
		if err == nil && whole.Match(out) {
			return true
		}
	}
	return false
}

// fromImage copies a program out of the image of the harness.
func (t Tools) fromImage(ctx context.Context, name, program string) error {
	return t.CopyOut(ctx, t.Image, "/tools/"+name, program)
}

// build installs the pinned version of a tool's module.
func (t Tools) build(ctx context.Context, tool tools.Tool, dir string) error {
	program, err := exec.LookPath("go")
	if err != nil {
		return errors.New("there is no go to build it with")
	}
	if tool.Module == "" {
		return errors.New("tools.yaml names no module to build it from")
	}
	_, _ = fmt.Fprintf(t.Log, "harness: builds %s %s, which this machine does not have. That takes some minutes, once\n", tool.Name, tool.Version)
	var said tail
	cmd := exec.CommandContext(ctx, program, "install", tool.Module+"@v"+tool.Version)
	cmd.Env = append(slices.Clone(t.Environ), "GOBIN="+dir, "CGO_ENABLED=0", "GOFLAGS=")
	cmd.Dir, cmd.Stderr = dir, &said // away from any go.work
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("go install %s@v%s: %w: %s", tool.Module, tool.Version, err, LastLines(said.String(), 5))
	}
	return nil
}

// CopyOut copies out of an image. The container is made for that, and does not run.
func (d Docker) CopyOut(ctx context.Context, of Copy) error {
	if err := d.RemoveContainer(ctx, of.Name); err != nil { // of a command that was killed
		return err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		_ = d.RemoveContainer(ctx, of.Name)
	}()
	if _, err := d.Run(ctx, "create", "--name", of.Name, "--label", StartLabel+"="+of.Start, of.Image); err != nil {
		return err
	}
	part := of.To + ".part" // a copy that was cut off has another name
	if err := os.RemoveAll(part); err != nil {
		return err
	}
	if strings.HasSuffix(of.From, "/.") {
		if err := os.MkdirAll(part, 0o755); err != nil {
			return err
		}
	}
	if _, err := d.Run(ctx, "cp", of.Name+":"+of.From, part); err != nil {
		return err
	}
	if err := fromContainer(part, strings.TrimSuffix(of.From, "/.")); err != nil {
		return err
	}
	return replace(part, of.To)
}

// ContainerPrefix begins the name of every container and image that the harness makes.
const ContainerPrefix = "ccf-harness-"
