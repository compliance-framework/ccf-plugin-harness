package stack

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Engine is what runs containers: Docker, with compose for the stack, or Apple's Container, which has no compose.
type Engine interface {
	// Name is docker or container.
	Name() string
	// Answers tells whether it works, and gives the architecture of its containers, such as arm64.
	Answers(ctx context.Context) (arch string, err error)

	HasImage(ctx context.Context, ref string) bool
	Pull(ctx context.Context, ref string) error
	// Build makes an image of a folder with a Dockerfile.
	Build(ctx context.Context, tag, arch, dir string) error
	RemoveImage(ctx context.Context, ref string) error
	// CopyOut copies out of an image. A link in it is refused.
	CopyOut(ctx context.Context, c Copy) error
	// NeedsHarness tells whether the image of the agent has to have /harness, for the way that files get into it.
	NeedsHarness() bool

	// RunEmulator starts an emulator on its own, with its port on this machine. Credentials copies what it wrote to creds, which
	// can be done when it answers.
	RunEmulator(ctx context.Context, e Emulator) error
	Credentials(ctx context.Context, name, creds string) error
	// Ended tells whether a container is there and does not run any more.
	Ended(ctx context.Context, name string) bool
	Logs(ctx context.Context, name string, lines int) string
	// RemoveContainer takes one away. One that is not there any more is no error.
	RemoveContainer(ctx context.Context, name string) error
	// Publisher names the containers behind a port of this machine; empty when there is none.
	Publisher(ctx context.Context, port int) string

	services
}

// Emulator is one that runs without the stack.
type Emulator struct {
	Name, Image, User string
	Creds             string // the folder on this machine for its credentials
	Args              []string
}

// Copy is a file, or what is in a folder when From ends with /., that is copied out of an image. That needs a container, so
// whoever asks for it knows its name before it is there, and can take it away when this is killed.
type Copy struct {
	Name, Start     string // of the container: its name, and the id of the start that it belongs to
	Image, From, To string
}

// services is the stack in an engine: those of compose.yaml.
type services interface {
	// up starts services and what they need. What runs already is left alone, unless anew is set, which is for one service alone.
	up(ctx context.Context, s *Stack, anew bool, services ...string) error
	// endProxy ends the proxy, which then has its reports in Root/emu/reports.
	endProxy(ctx context.Context, s *Stack) error
	// proxyReady is called when the proxy answers, so that ca.pem is in Root/emu.
	proxyReady(ctx context.Context, s *Stack) error
	remove(ctx context.Context, s *Stack, services ...string) error
	exec(ctx context.Context, s *Stack, streams Streams, service string, args ...string) error
	// running is false only when it is sure.
	running(ctx context.Context, s *Stack, service string) bool
	logs(ctx context.Context, s *Stack, out io.Writer, lines int, services ...string) error
	// agent runs the agent in a container of that name, and leaves that for removeAgent.
	agent(ctx context.Context, s *Stack, name, config string, log io.Writer) (exitCode int, err error)
	removeAgent(ctx context.Context, name string) error
	// agents names the containers of agents that a start has, also of one that does not run any more.
	agents(ctx context.Context, start string) ([]string, error)
	// addresses is where the agent finds the services.
	addresses(ctx context.Context, s *Stack) (addresses, error)

	owners(ctx context.Context) ([]owner, error)
	// claim makes the claim. When it is there already it stays, and that is no error.
	claim(ctx context.Context, start, dir string) error
	// takeDown removes everything that has the id of a start.
	takeDown(ctx context.Context, dir, start string) error
	// byHand is how a user removes a stack that has no id.
	byHand() string
}

// addresses are what a container of the stack takes for the others.
type addresses struct{ api, registry, proxy string } // host:port

// The engines by name.
const (
	DockerEngine    = "docker"
	ContainerEngine = "container"
)

// EngineOf gives an engine by its name, and does not ask whether it is there. No name is docker, as in a state.json without one.
func EngineOf(name string, environ []string) (Engine, error) {
	switch name {
	case "", DockerEngine:
		return Docker{Environ: environ}, nil
	case ContainerEngine:
		return Container{Environ: environ}, nil
	}
	return nil, fmt.Errorf("the engine is %s or %s", DockerEngine, ContainerEngine)
}

// Choose gives the engine that is asked for, or without a name the first one that works, docker before container. arch is that
// of its containers. note says why, for the user.
func Choose(ctx context.Context, name string, environ []string) (e Engine, arch, note string, err error) {
	if name != "" {
		if e, err = EngineOf(name, environ); err != nil {
			return nil, "", "", err
		}
		arch, err = e.Answers(ctx)
		return e, arch, "uses " + name + ", as asked for", err
	}
	docker, container := Docker{Environ: environ}, Container{Environ: environ}
	arch, noDocker := docker.Answers(ctx)
	if noDocker == nil {
		return docker, arch, "uses docker", nil
	}
	if ctx.Err() != nil {
		return nil, "", "", ctx.Err()
	}
	if _, err := exec.LookPath(ContainerEngine); err != nil {
		return nil, "", "", infraf("%w. Apple's container is not there either", noDocker)
	}
	arch, err = container.Answers(ctx)
	if err != nil {
		return nil, "", "", infraf("neither docker nor container works. Start one of them.\n%w\n%w", noDocker, err)
	}
	return container, arch, "uses Apple's container, since docker is not there or does not answer", nil
}

// EngineError is a command of an engine that failed, with what it said.
type EngineError struct {
	Engine  string
	Command string // its first words
	Said    string
	Err     error
}

func (e *EngineError) Error() string {
	return fmt.Sprintf("%s %s: %s", e.Engine, e.Command, cmp.Or(e.Said, e.Err.Error()))
}

func (e *EngineError) Unwrap() error { return e.Err }

// Streams are the files of a command. What is nil goes nowhere, but for the end of the errors, which goes into the error.
type Streams struct {
	In       io.Reader
	Out, Err io.Writer
}

// stream runs one command of an engine. Its error is an *EngineError inside an *InfraError, or that of ctx.
func stream(ctx context.Context, engine string, environ []string, s Streams, args ...string) error {
	program, err := exec.LookPath(engine)
	if err != nil {
		return infraf("%s is not installed, or not on the PATH", engine)
	}
	var said tail
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = environ
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s.In, s.Out, &said
	if s.Err != nil {
		var one sync.Mutex // both can lead to the same place, and are written at the same time
		if s.Out != nil {
			cmd.Stdout = locked{&one, s.Out}
		}
		cmd.Stderr = io.MultiWriter(&said, locked{&one, s.Err})
	}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%s %s was stopped: %w", engine, firstWords(args), ctx.Err())
		}
		return &InfraError{Err: &EngineError{Engine: engine, Command: firstWords(args), Said: strings.TrimSpace(said.String()), Err: err}}
	}
	return nil
}

type locked struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l locked) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

// buildPatience is for one image, with the images that it is made from.
var buildPatience = 10 * time.Minute

// built runs a build with an end. look is what to look at when it does not come to its own.
func built(ctx context.Context, engine, look string, environ []string, args ...string) error {
	limited, cancel := context.WithTimeout(ctx, buildPatience)
	defer cancel()
	var out tail
	err := stream(limited, engine, environ, Streams{Out: &out}, args...)
	if limited.Err() != nil && ctx.Err() == nil {
		return infraf("%s did not build an image in %v. Look at its builder: %s", engine, buildPatience, look)
	}
	if said := strings.TrimSpace(out.String()); err != nil && ctx.Err() == nil && said != "" {
		return fmt.Errorf("%w\n%s", err, said)
	}
	return err
}

// output runs one command and gives what it printed.
func output(ctx context.Context, engine string, environ []string, args ...string) (string, error) {
	var out bytes.Buffer
	err := stream(ctx, engine, environ, Streams{Out: &out}, args...)
	return strings.TrimSpace(out.String()), err
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
