package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// buildError is a repo that does not build: a finding, and no fault of the stack.
type buildError struct {
	repo, step, log string // log is the file under --out
}

func (e *buildError) Error() string {
	return fmt.Sprintf("%s does not build: %s failed, see %s", e.repo, e.step, e.log)
}

// builder makes the images of the plugin and the bundles in a folder of the run, since a checkout can be read-only.
type builder struct {
	o     Options
	work  string
	tag   string // of what it pushes, and of nothing that another run built
	clean *masker
	note  func(string)
}

func (b *builder) plugin(ctx context.Context, name, dir string) error {
	src, err := b.copy(ctx, name, dir)
	if err != nil {
		return err
	}
	if err := b.step(ctx, name, src, "goreleaser", "release", "--snapshot", "--clean"); err != nil {
		return err
	}
	return b.push(ctx, name, src, "upload", "--annotate=org.ccf.plugin.protocol.version=2", "dist/")
}

func (b *builder) policies(ctx context.Context, name, dir string) error {
	src, err := b.copy(ctx, name, dir)
	if err != nil {
		return err
	}
	for _, args := range [][]string{{"test", "policies"}, {"check", "--strict", "policies"}} {
		if err := b.step(ctx, name, src, "opa", args...); err != nil {
			return err
		}
	}
	// The image has what cmd/policy-bundle of the shared workflows packs for a release: policies/ with its data files as they are
	// in the repo. What opa builds from that is only a check, since it depends on the version of opa and is not what an agent reads.
	packed := filepath.Join(b.work, "packed", name)
	data, left, err := pack(filepath.Join(src, "policies"), filepath.Join(packed, "policies"), filepath.Join(packed, bundleFile))
	if e, ok := errors.AsType[*packError](err); ok {
		return b.failed(name, "pack policies", e.Error())
	}
	if err != nil {
		return err
	}
	if left != nil {
		b.note(fmt.Sprintf("%s has files in policies/ that are not in its image, because opa and the agent read data from data.json, data.yaml and data.yml only: %s", name, strings.Join(left, ", ")))
	}
	if data != nil {
		b.note(name + " has data files, and its image has them here: " + strings.Join(data, ", ") + ". A release made with a shared workflow that uploads what `opa build` writes has them where an agent does not look, so its policies run without them")
	}
	for _, args := range [][]string{{"build", "-b", "policies", "-o", "opa.tar.gz"}, {"check", "-b", "policies"}} {
		if err := b.step(ctx, name, packed, "opa", args...); err != nil {
			return err
		}
	}
	return b.push(ctx, name, packed, "upload-single", bundleFile)
}

// failed writes to the log of a repo why a step of the harness's own did not work.
func (b *builder) failed(repo, step, why string) error {
	log := filepath.Join(buildDir, repo+".log")
	f, err := os.OpenFile(filepath.Join(b.o.Out, log), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "$ %s\n%s\n", step, why)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return &buildError{repo: repo, step: step, log: log}
}

// push is no step of the build: when the registry does not take an image, that is the stack's fault.
func (b *builder) push(ctx context.Context, name, src string, args ...string) error {
	err := b.step(ctx, name, src, "gooci", append(args, b.o.Registry+"/"+name+":"+b.tag)...)
	if e, ok := errors.AsType[*buildError](err); ok {
		return fmt.Errorf("%s was built and not pushed: %s failed, see %s", name, e.step, e.log)
	}
	return err
}

// step runs a tool, and writes what it says to a log under --out. A tool that ends with a code gives a buildError.
func (b *builder) step(ctx context.Context, repo, dir, tool string, args ...string) error {
	program, err := b.o.Stack.Tool(tool)
	if err != nil {
		return err
	}
	log := filepath.Join(buildDir, repo+".log")
	if err := os.MkdirAll(filepath.Join(b.o.Out, buildDir), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(b.o.Out, log), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	step := strings.Join(append([]string{tool}, args...), " ")
	var said bytes.Buffer
	out := b.clean.writer(io.MultiWriter(f, &said))
	_, _ = fmt.Fprintf(out, "$ %s\n", step)
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, out, out
	cmd.Env = append(b.environ(filepath.Dir(program)), "GIT_CEILING_DIRECTORIES="+filepath.Dir(b.work)) // the copy is in no repo
	inGroup(cmd)
	err = cmd.Run()
	if closing := out.Close(); err == nil {
		err = closing
	}
	if _, failed := errors.AsType[*exec.ExitError](err); !failed || ctx.Err() != nil {
		return errors.Join(err, ctx.Err())
	}
	if why := noNetwork.FindString(said.String()); why != "" {
		return fmt.Errorf("%s: %s could not download what it needs, see %s: %s", repo, step, log, strings.TrimSpace(why))
	}
	return &buildError{repo: repo, step: step, log: log}
}

// noNetwork finds the line in which Go says that a module could not be downloaded because of the network.
var noNetwork = regexp.MustCompile(`(?m)^.*(?:proxy\.golang\.org|sum\.golang\.org|storage\.googleapis\.com).*(?:dial tcp|no such host|i/o timeout|TLS handshake timeout|connection refused|connection reset).*$`)

// environ has the folder of the pinned tools first in PATH, because a hook of a build can call one.
func (b *builder) environ(tools string) []string {
	out := []string{}
	path := tools
	for _, entry := range b.o.Environ {
		if value, ok := strings.CutPrefix(entry, "PATH="); ok {
			path = tools + string(os.PathListSeparator) + value
			continue
		}
		out = append(out, entry)
	}
	return append(out, "PATH="+path)
}

// inGroup gives a command a process group of its own, which ends with it when the run is stopped.
func inGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
}

// copy copies a checkout without its history, without what git ignores, and without what an earlier build left.
func (b *builder) copy(ctx context.Context, name, dir string) (string, error) {
	dst := filepath.Join(b.work, "src", name)
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	list, known := sources(ctx, root)
	if !known {
		return dst, copyTree(root, dst)
	}
	for _, rel := range list {
		if strings.HasPrefix(rel, "dist/") {
			continue
		}
		from, to := filepath.Join(root, filepath.FromSlash(rel)), filepath.Join(dst, filepath.FromSlash(rel))
		info, err := os.Lstat(from)
		if errors.Is(err, fs.ErrNotExist) {
			continue // it was removed, and that is not committed
		}
		if err == nil {
			err = os.MkdirAll(filepath.Dir(to), 0o755)
		}
		if err == nil && info.IsDir() { // a submodule, or another checkout
			err = copyTree(from, to)
		} else if err == nil {
			err = copyOne(from, to, info.Mode())
		}
		if err != nil {
			return "", err
		}
	}
	return dst, nil
}

func copyTree(root, dst string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		switch {
		case rel == ".git" || rel == "dist" && d.IsDir():
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil // the .git of a worktree is a file
		case d.IsDir():
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		return copyOne(path, filepath.Join(dst, rel), d.Type())
	})
}

func copyOne(from, to string, mode fs.FileMode) error {
	switch {
	case mode&fs.ModeSymlink != 0:
		target, err := os.Readlink(from)
		if err != nil {
			return err
		}
		return os.Symlink(target, to)
	case !mode.IsRegular():
		return nil
	}
	return copyFile(from, to)
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(to, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, info.Mode().Perm()|0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}
