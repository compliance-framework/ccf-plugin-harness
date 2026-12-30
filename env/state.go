package env

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/e2e/stack"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
)

const (
	stateFile = "state.json"
	// markFile tells a folder of the harness from another one with the name emu.
	markFile = ".ccf-plugin-harness"
)

// state is state.json: what `up` started. Each thing is written down before it starts, or, for a process, as soon as it has a
// number, so that `down` finds it whatever happened in between.
type state struct {
	Mode       string    `json:"mode"`
	Engine     string    `json:"engine,omitempty"` // of the containers; empty is docker
	ID         string    `json:"id"`               // of this start: it is in the name of each container and in the command line of each process
	Started    time.Time `json:"started"`
	Containers []string  `json:"containers,omitempty"` // by name
	Images     []string  `json:"images,omitempty"`     // that `up` built
	Processes  []process `json:"processes,omitempty"`
	Project    string    `json:"project,omitempty"` // of compose
	Reload     *reload   `json:"reload,omitempty"`

	dir string // Root/emu
}

type process struct {
	Name string `json:"name"`
	PID  int    `json:"pid"`
}

// reload is what `reload` has to know of `up`.
type reload struct {
	Source   string `json:"source"`   // the emulator's folder
	Contract string `json:"contract"` // the same, or a copy when that one is read-only and lacks a subset
	LogLevel string `json:"logLevel"`
}

// lock lets one command at a time work on a root. It ends with the process, however that ends.
func lock(root string) (unlock func(), err error) {
	folder, err := os.Open(root)
	if errors.Is(err, fs.ErrNotExist) {
		return func() {}, nil // nothing is up there
	}
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(folder.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) {
		_ = folder.Close()
		return nil, infraf("another harness env works on %s. Try again when it has ended", root)
	} // a file system without locks has none, as before
	return func() { _ = folder.Close() }, nil
}

func (s *state) save() error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return files.Write(s.dir, stateFile, append(data, '\n'), 0o600)
}

// readState gives nil when there is none.
func readState(dir string) (*state, error) {
	data, err := files.Read(os.DirFS(dir), stateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil //nolint:nilnil // nothing is up, which is no error
	}
	if err != nil {
		return nil, err
	}
	s := &state{}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("%s: is not one that harness env wrote", filepath.Join(dir, stateFile))
	}
	s.dir = dir
	return s, s.check()
}

var idRule = regexp.MustCompile(`^[0-9a-f]{12}$`)

// check refuses a file that would make `down` stop what the harness did not start.
func (s *state) check() error {
	refuse := func(what string) error {
		return fmt.Errorf("%s: %s is not one that harness env started, so nothing is stopped", filepath.Join(s.dir, stateFile), what)
	}
	if !idRule.MatchString(s.ID) {
		return refuse("the start " + strconv.Quote(s.ID))
	}
	for _, name := range slices.Concat(s.Containers, s.Images) {
		if !strings.HasPrefix(name, stack.ContainerPrefix) || !strings.HasSuffix(name, s.ID) {
			return refuse(strconv.Quote(name))
		}
	}
	if s.Project != "" && s.Project != stack.Project {
		return refuse("the project " + strconv.Quote(s.Project))
	}
	return nil
}

// name is a name for a container or an image of this start.
func (s *state) name(what string) string { return stack.ContainerPrefix + what + "-" + s.ID }

// start starts a process that outlives this one, in a session of its own, and writes it down. Its output goes to a file.
// The command line has to have the ID in it.
func (s *state) start(name, program string, environ []string, args ...string) error {
	if !strings.Contains(strings.Join(append([]string{program}, args...), " "), s.ID) {
		return fmt.Errorf("env: the command line of the %s does not have the id of this start", name)
	}
	if err := os.MkdirAll(filepath.Join(s.dir, "logs"), 0o755); err != nil {
		return err
	}
	log, err := os.OpenFile(s.log(name), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = log.Close() }()
	cmd := exec.Command(program, args...) // no context: it stays when the harness ends
	cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = environ, s.dir, log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	ended := make(chan struct{})
	go func() { _ = cmd.Wait(); close(ended) }() // so that one that ends at once is gone, and no zombie
	s.Processes = append(s.Processes, process{Name: name, PID: pid})
	s.known(process{Name: name, PID: pid}, ended)
	return s.save()
}

// known waits until a new process has its command line. For some milliseconds it has none, and `down` would take it for another
// one and leave it.
func (s *state) known(p process, ended <-chan struct{}) {
	for start := time.Now(); !s.runs(p) && time.Since(start) < time.Second; {
		select {
		case <-ended:
			return
		case <-time.After(time.Millisecond):
		}
	}
}

func (s *state) log(name string) string { return filepath.Join(s.dir, "logs", name+".log") }

// end stops the processes of some names, the last one first, and takes them off the list.
func (s *state) end(ctx context.Context, names ...string) error {
	for i := len(s.Processes) - 1; i >= 0; i-- {
		p := s.Processes[i]
		if !slices.Contains(names, p.Name) {
			continue
		}
		if err := s.stop(ctx, p); err != nil {
			return err
		}
		s.Processes = slices.Delete(s.Processes, i, i+1)
		if err := s.save(); err != nil {
			return err
		}
	}
	return nil
}

func (s *state) stop(ctx context.Context, p process) error {
	if !s.runs(p) {
		return nil
	}
	if err := syscall.Kill(p.PID, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("the %s, process %d: %w", p.Name, p.PID, err)
	}
	ctx, cancel := context.WithTimeout(ctx, stopPatience)
	defer cancel()
	for s.runs(p) {
		select {
		case <-ctx.Done():
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return ctx.Err()
			}
			if err := syscall.Kill(p.PID, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
				return fmt.Errorf("the %s, process %d: %w", p.Name, p.PID, err)
			}
			return nil
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil
}

// runs tells whether a process still runs and is the one that was started: a number is given to another one some day.
func (s *state) runs(p process) bool {
	return p.PID > 1 && strings.Contains(commandLine(p.PID), s.ID)
}

// commandLine gives the arguments of a process; empty when it has ended.
func commandLine(pid int) string {
	if data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
		return strings.ReplaceAll(string(data), "\x00", " ")
	}
	out, err := exec.Command("ps", "-ww", "-o", "command=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return ""
	}
	return string(out)
}
