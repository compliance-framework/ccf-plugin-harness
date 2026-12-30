package stack

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/parcel"
)

// The fake of Apple's container keeps its containers and networks in a folder, and refuses what the real one
// refuses, with its words. These are what 1.7.1 said on a Mac. What a container does is up to the test: actions/IMAGE is a
// script, which gets the folder of `env wait` and all its files as FILES and ROOTFS. One that is not there runs on. A container
// that waits does it when `env put` has come. The harness mounts nothing, so the fake knows no volumes.
//
// It is this test's own program, called as container: see fakeContainer.

const fakeEnv = "HARNESS_FAKE_CONTAINER"

type fakeThing struct {
	ID            string         `json:"id"`
	Configuration map[string]any `json:"configuration"`
	Status        map[string]any `json:"status"`
}

type fakeState struct {
	Containers, Networks []fakeThing
	Waits                map[string][]string // container: its folder, and the command behind it
	Next                 int
}

// fakeContainer puts the fake on the PATH and gives its folder.
func fakeContainer(t *testing.T) (Container, string) {
	t.Helper()
	bin, dir := t.TempDir(), t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	text := "#!/bin/sh\nexport GORACE=atexit_sleep_ms=0 " + fakeEnv + "='" + dir + "'\nexec '" + self + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "container"), []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "actions"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	return Container{Environ: os.Environ()}, dir
}

// action says what an image does.
func action(t *testing.T, dir, image, script string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "actions", strings.ReplaceAll(image, "/", "_")), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// calls are the commands since the last time.
func calls(t *testing.T, dir string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "calls"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(dir, "calls"))
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func stateOf(t *testing.T, dir string) fakeState {
	t.Helper()
	s, err := loadFake(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func loadFake(dir string) (fakeState, error) {
	s := fakeState{Waits: map[string][]string{}}
	data, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(data, &s)
}

type fakeError struct{ code, text string }

func (e *fakeError) Error() string {
	if e.code == "" {
		return "Error: " + e.text
	}
	return "Error: " + e.code + ": \"" + e.text + "\""
}

type exitCode int

func (e exitCode) Error() string { return "" }

// runFake is the program container.
func runFake(dir string, args []string) int {
	log, err := os.OpenFile(filepath.Join(dir, "calls"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		_, _ = fmt.Fprintln(log, strings.Join(args, " "))
		_ = log.Close()
	}
	flags, rest := parseFake(args)
	step := dir + "/none"
	if at := ".after"; slices.Contains([]string{"run", "copy", "exec", "network"}, rest[0]) && !slices.Contains(rest, "list") {
		if flags["--detach"] == nil && rest[0] == "run" {
			at = ".begun" // the one in the foreground: it stays there
		}
		step = filepath.Join(dir, "hang", nextStep(dir)+at)
	}
	hang(strings.TrimSuffix(strings.TrimSuffix(step, ".after"), ".begun") + ".before")
	defer hang(step)
	f := fake{dir: dir}
	f.lock, err = os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err == nil {
		err = f.locked()
	}
	if err == nil {
		err = f.do(args)
		if e := f.save(); e != nil {
			err = errors.Join(err, e)
		}
	}
	if code, ok := errors.AsType[exitCode](err); ok {
		return int(code)
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// hang stands still when a test has made a file of that name, until it is killed.
func hang(name string) {
	if _, err := os.Stat(name); err == nil {
		_ = os.WriteFile(filepath.Join(filepath.Dir(filepath.Dir(name)), "hung"), nil, 0o600)
		time.Sleep(time.Hour)
	}
}

// nextStep counts the commands that change something.
func nextStep(dir string) string {
	for n := 1; ; n++ {
		f, err := os.OpenFile(filepath.Join(dir, "step-"+strconv.Itoa(n)), os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			_ = f.Close()
			return strconv.Itoa(n)
		}
		if !errors.Is(err, os.ErrExist) {
			return "none"
		}
	}
}

type fake struct {
	fakeState
	dir  string
	lock *os.File
}

func (f *fake) locked() error {
	if err := syscall.Flock(int(f.lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	var err error
	f.fakeState, err = loadFake(f.dir)
	return err
}

func (f *fake) unlocked() error {
	return errors.Join(f.save(), syscall.Flock(int(f.lock.Fd()), syscall.LOCK_UN))
}

// save replaces the file in one step, so that a fake which is killed while it writes leaves the old one, and not an empty one.
func (f *fake) save() error {
	data, err := json.Marshal(f.fakeState)
	if err != nil {
		return err
	}
	name := filepath.Join(f.dir, "state.json")
	if err := os.WriteFile(name+".new", data, 0o600); err != nil {
		return err
	}
	return os.Rename(name+".new", name)
}

func at(list []fakeThing, id string) int {
	return slices.IndexFunc(list, func(t fakeThing) bool { return t.ID == id })
}

func (f *fake) do(args []string) error {
	if _, err := os.Stat(filepath.Join(f.dir, "off")); err == nil && args[0] != "--version" {
		return &fakeError{"interrupted", "internalError: \"XPC connection error: Connection invalid\"\nEnsure container system service has been started with `container system start`."}
	}
	flags, rest := parseFake(args)
	switch strings.Join(rest[:min(2, len(rest))], " ") {
	case "network create":
		if at(f.Networks, rest[2]) >= 0 {
			return &fakeError{"", "network " + rest[2] + " already exists"}
		}
		f.Networks = append(f.Networks, fakeThing{ID: rest[2], Configuration: map[string]any{"name": rest[2], "internal": flags["--internal"] != nil, "labels": labelsOf(flags)}})
		fmt.Println(rest[2])
		return nil
	case "network list":
		return printFake(f.Networks)
	case "network delete":
		for _, name := range rest[2:] {
			if at(f.Networks, name) < 0 {
				return &fakeError{"notFound", "failed to delete one or more networks: [\"" + name + "\"]"}
			}
			if slices.ContainsFunc(f.Containers, func(t fakeThing) bool { return t.Configuration["network"] == name }) { // one that has ended too
				return &fakeError{"", "delete failed for one or more networks: [\"" + name + "\"]"}
			}
			f.Networks = slices.Delete(f.Networks, at(f.Networks, name), at(f.Networks, name)+1)
		}
		return nil
	case "image inspect", "image pull", "image delete":
		return nil
	}
	switch rest[0] {
	case "build":
		if flags["--quiet"] != nil { // 1.7.1 makes the image and never ends
			if err := f.unlocked(); err != nil {
				return err
			}
			time.Sleep(time.Hour)
		}
		fmt.Fprintln(os.Stderr, "#5 [2/2] COPY files/ /")
		if _, err := os.Stat(filepath.Join(f.dir, "no-build")); err == nil {
			return &fakeError{"unknown", "failed to solve"}
		}
		return nil
	case "list":
		list := slices.DeleteFunc(slices.Clone(f.Containers), func(t fakeThing) bool { return flags["--all"] == nil && t.Status["state"] != "running" })
		return printFake(f.behind(list))
	case "run":
		return f.run(flags, rest[1:])
	case "stop", "delete":
		for _, name := range rest[1:] {
			i := at(f.Containers, name)
			if i < 0 {
				return &fakeError{"notFound", "container with ID " + name + " not found"}
			}
			if rest[0] == "stop" {
				f.Containers[i].Status = map[string]any{"state": "stopped", "networks": []any{}}
				continue
			}
			if f.Containers[i].Status["state"] == "running" && flags["--force"] == nil {
				return &fakeError{"", "internalError: \"failed to delete container\" (cause: \"invalidState: \"container " + name + " is running and can not be deleted\"\")"}
			}
			f.Containers = slices.Delete(f.Containers, i, i+1)
			delete(f.Waits, name)
		}
		return nil
	case "logs":
		if at(f.Containers, rest[1]) < 0 {
			return &fakeError{"", "failed to get logs for container " + rest[1] + " (cause: \"internalError: \"failed to open container logs: notFound: \"container with ID " + rest[1] + " not found\"\"\")"}
		}
		fmt.Println("the log of", rest[1])
		return nil
	case "copy":
		name, from, _ := strings.Cut(rest[1], ":")
		if err := f.mustRun(name); err != nil {
			return err
		}
		return exec.Command("cp", "-R", filepath.Join(f.dir, "rootfs", name, from), rest[2]).Run() // it keeps a link as it is
	case "exec":
		if err := f.mustRun(rest[1]); err != nil {
			return err
		}
		if len(rest) > 4 && rest[2] == "/harness" {
			return f.harness(rest[1], rest[4], rest[5:])
		}
		return f.act("exec-"+fmt.Sprint(f.Containers[at(f.Containers, rest[1])].Configuration["reference"]), rest[1], rest[2:])
	}
	return fmt.Errorf("the fake does not know %v", args)
}

// behind shows an agent that has ended as one that runs, once for every byte of the file late, as the real one does for a moment.
func (f *fake) behind(list []fakeThing) []fakeThing {
	late := filepath.Join(f.dir, "late")
	left, _ := os.ReadFile(late)
	for i, t := range list {
		if len(left) > 0 && strings.Contains(t.ID, "agent") && t.Status["state"] == "stopped" {
			list[i].Status = map[string]any{"state": "running", "networks": []any{}}
			_ = os.WriteFile(late, left[1:], 0o600)
		}
	}
	return list
}

func (f *fake) mustRun(name string) error {
	i := at(f.Containers, name)
	if i < 0 {
		return &fakeError{"", "get failed: container " + name + " not found"}
	}
	if f.Containers[i].Status["state"] != "running" {
		return &fakeError{"", "container " + name + " is not running"}
	}
	return nil
}

func (f *fake) run(flags map[string][]string, rest []string) error {
	name, network := flags["--name"][0], "default"
	if at(f.Containers, name) >= 0 {
		return &fakeError{"", "container with id " + name + " already exists"}
	}
	if n := flags["--network"]; n != nil {
		network = n[0]
	}
	if network != "default" && network != "none" && at(f.Networks, network) < 0 {
		return &fakeError{"notFound", "network " + network + " not found"}
	}
	var ports []map[string]any
	for _, p := range flags["--publish"] {
		part := strings.Split(p, ":")
		port, _ := strconv.Atoi(part[1])
		ports = append(ports, map[string]any{"hostAddress": part[0], "hostPort": port, "count": 1})
	}
	f.Next++
	c := fakeThing{ID: name, Configuration: map[string]any{"labels": labelsOf(flags), "image": map[string]any{"reference": rest[0]}, "reference": rest[0], "publishedPorts": ports, "network": network},
		Status: map[string]any{"state": "running", "networks": []any{map[string]any{"network": network, "ipv4Address": fmt.Sprintf("192.168.65.%d/24", f.Next+1)}}}}
	if e := flags["--env-file"]; e != nil {
		data, err := os.ReadFile(e[0])
		if err != nil {
			return &fakeError{"invalidArgument", "failed to read envfile at " + e[0]}
		}
		if err := os.WriteFile(filepath.Join(f.dir, name+".env"), data, 0o600); err != nil {
			return err
		}
	}
	f.Containers = append(f.Containers, c)
	if err := os.MkdirAll(filepath.Join(f.dir, "rootfs", name), 0o755); err != nil {
		return err
	}
	var err error
	if len(rest) > 3 && rest[1] == "env" && rest[2] == "wait" {
		f.Waits[name] = slices.DeleteFunc(slices.Clone(rest[3:]), func(word string) bool { return strings.HasPrefix(word, "--relay=") })
		if flags["--detach"] == nil {
			err = f.wait(name)
		}
	} else {
		err = f.act(rest[0], name, rest[1:])
	}
	if at(f.Containers, name) < 0 {
		return err // it was taken away
	}
	if flags["--detach"] == nil || err != nil {
		f.Containers[at(f.Containers, name)].Status = map[string]any{"state": "stopped", "networks": []any{}}
	}
	if _, ran := errors.AsType[exitCode](err); err != nil && !ran {
		f.Containers = slices.Delete(f.Containers, at(f.Containers, name), at(f.Containers, name)+1)
	}
	if flags["--detach"] != nil {
		if _, ended := errors.AsType[exitCode](err); ended {
			err = nil // whoever detaches does not hear of it
		}
		fmt.Println(name)
	}
	return err
}

// wait is a container in the foreground, whose program begins when its files are there.
func (f *fake) wait(name string) error {
	for !f.begun(name) {
		if err := f.unlocked(); err != nil {
			return err
		}
		time.Sleep(5 * time.Millisecond)
		if err := f.locked(); err != nil {
			return err
		}
		if at(f.Containers, name) < 0 {
			return exitCode(137)
		}
	}
	return f.act(fmt.Sprint(f.Containers[at(f.Containers, name)].Configuration["reference"]), name, f.Waits[name][1:])
}

func (f *fake) begun(name string) bool {
	_, err := os.Stat(filepath.Join(f.files(name), ".begun"))
	return err == nil
}

// files is the folder of a container that waits.
func (f *fake) files(name string) string {
	if f.Waits[name] == nil {
		return "none"
	}
	return filepath.Join(f.dir, "rootfs", name, f.Waits[name][0])
}

// harness is /harness in a container that waits.
func (f *fake) harness(name, command string, args []string) error {
	folder, reference := f.files(name), fmt.Sprint(f.Containers[at(f.Containers, name)].Configuration["reference"])
	if command == "put" {
		if _, err := os.Stat(filepath.Join(f.dir, "no-put")); err == nil {
			return exitCode(3)
		}
		if len(args) != 1 || args[0] != f.Waits[name][0] {
			return fmt.Errorf("the files go to %v, and the container waits for %v", args, f.Waits[name])
		}
		if err := errors.Join(os.MkdirAll(folder, 0o755), parcel.Open(os.Stdin, folder), os.WriteFile(filepath.Join(folder, ".begun"), nil, 0o600)); err != nil {
			return err
		}
		if strings.Contains(name, "agent") {
			return nil // the one in the foreground goes on
		}
		return f.act(reference, name, f.Waits[name][1:])
	}
	if args[0] == "--end" {
		args = args[1:]
		if err := f.act("end-"+reference, name, nil); err != nil {
			return err
		}
	}
	var items []parcel.Item
	for _, one := range args[1:] {
		if _, err := os.Stat(filepath.Join(folder, one)); err == nil {
			items = append(items, parcel.Item{From: filepath.Join(folder, one), To: one})
		}
	}
	return parcel.Write(os.Stdout, items...)
}

func (f *fake) act(what, name string, args []string) error {
	script := filepath.Join(f.dir, "actions", strings.ReplaceAll(what, "/", "_"))
	if _, err := os.Stat(script); err != nil {
		return nil
	}
	p, err := os.StartProcess("/bin/sh", append([]string{"sh", script}, args...), &os.ProcAttr{Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
		Env: append(os.Environ(), "FILES="+f.files(name), "ROOTFS="+filepath.Join(f.dir, "rootfs", name))})
	if err != nil {
		return err
	}
	state, err := p.Wait()
	if err != nil {
		return err
	}
	if state.ExitCode() != 0 {
		return exitCode(state.ExitCode())
	}
	return nil
}

func labelsOf(flags map[string][]string) map[string]string {
	out := map[string]string{}
	for _, l := range flags["--label"] {
		key, value, _ := strings.Cut(l, "=")
		out[key] = value
	}
	return out
}

func printFake(list []fakeThing) error {
	if list == nil {
		list = []fakeThing{}
	}
	return json.NewEncoder(os.Stdout).Encode(list)
}

// parseFake knows the flags that the harness uses, and those without a value.
func parseFake(args []string) (map[string][]string, []string) {
	flags := map[string][]string{}
	var rest []string
	for i := 0; i < len(args); i++ {
		words := len(rest)
		if words > 0 && (rest[0] == "run" && words > 1 || rest[0] == "exec" && words > 1) || !strings.HasPrefix(args[i], "-") {
			rest = append(rest, args[i])
			continue
		}
		switch args[i] {
		case "--all", "--detach", "--interactive", "--force", "--read-only", "--quiet", "--internal":
			flags[args[i]] = []string{""}
		case "--name", "--network", "--label", "--memory", "--publish", "--tmpfs", "--user", "--tag", "--platform", "--entrypoint", "--env-file", "--progress", "--format", "--time", "-s", "-n":
			flags[args[i]] = append(flags[args[i]], args[i+1])
			i++
		case "--version":
			version := "container CLI version 1.7.1 (build: release, commit: a15b460)"
			if data, err := os.ReadFile(filepath.Join(os.Getenv(fakeEnv), "version")); err == nil {
				version = string(data)
			}
			fmt.Println(version)
			os.Exit(0)
		default:
			fmt.Fprintf(os.Stderr, "Error: Unknown option '%s'\n", args[i])
			os.Exit(64)
		}
	}
	return flags, rest
}
