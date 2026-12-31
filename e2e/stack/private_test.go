package stack

import (
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const killHelper = "HARNESS_KILLED_IN"

// secrets are the files in a folder that have one, and those of them that somebody else on the machine can read.
func secrets(t *testing.T, dir string) (all, open []string) {
	t.Helper()
	closed := map[string]bool{}
	err := filepath.WalkDir(dir, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		closed[name] = closed[filepath.Dir(name)] || info.Mode().Perm()&0o077 == 0
		if !info.Mode().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(name)
		if slices.ContainsFunc([]string{"db-secret", "jwt-secret", "agent-secret", `{"token":"t"}`}, func(s string) bool { return strings.Contains(string(data), s) }) {
			all = append(all, name)
			if !closed[name] {
				open = append(open, name)
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return all, open
}

// TestKilledHelper is the program that the next test kills: a start with everything that copies or has a secret.
func TestKilledHelper(t *testing.T) {
	root := os.Getenv(killHelper)
	if root == "" {
		t.Skip("it is a part of TestKilledAtEachStep")
	}
	c := Container{Environ: os.Environ()}
	s := stackAt(root, c)
	s.must(t, c.CopyOut(t.Context(), Copy{Name: ContainerPrefix + "copy-" + own, Start: own, Image: "emu:1", From: "/contract/.", To: s.ContractDir()}))
	s.must(t, s.save())
	started(t, s, c)
	config := filepath.Join(root, "run.yml")
	s.must(t, os.WriteFile(config, []byte("the config"), 0o600))
	_, err := s.RunAgent(t.Context(), config, io.Discard)
	s.must(t, err)
}

// Whenever a start is killed: until then nobody else can read a secret, and `down` leaves none, and no container.
func TestKilledAtEachStep(t *testing.T) {
	steps := 0
	for _, when := range []string{".before", ".after", ".begun"} {
		for n, ran := 1, false; !ran; n++ {
			if !t.Run(strconv.Itoa(n)+when, func(t *testing.T) { ran = killedAt(t, n, when) }) {
				return // the next steps fail in the same way, and none of them comes to the end
			}
			steps++
		}
	}
	if steps < 25 {
		t.Errorf("only %d steps: the fake does not stand still", steps)
	}
}

// killedAt tells whether the start came to its end, since it has no such step.
func killedAt(t *testing.T, step int, when string) (ran bool) {
	s, c, dir := onContainer(t)
	action(t, dir, "emu:1", `mkdir -p "$ROOTFS/creds" "$ROOTFS/contract"; echo '{"token":"t"}' > "$ROOTFS/creds/creds.json"; echo '{}' > "$ROOTFS/contract/scope.json"; chmod 644 "$ROOTFS/creds/creds.json"`)
	action(t, dir, "agent:1", "exit 0")
	s.must(t, os.Mkdir(filepath.Join(dir, "hang"), 0o755))
	s.must(t, os.WriteFile(filepath.Join(dir, "hang", strconv.Itoa(step)+when), nil, 0o600))
	cmd := exec.Command(os.Args[0], "-test.run=^TestKilledHelper$")
	cmd.Env, cmd.SysProcAttr = append(os.Environ(), killHelper+"="+s.Root), &syscall.SysProcAttr{Setpgid: true}
	var said strings.Builder
	cmd.Stdout, cmd.Stderr = &said, &said
	s.must(t, cmd.Start())
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	for hung := false; !hung; {
		select {
		case err := <-ended:
			if err != nil {
				t.Fatalf("%v\n%s", err, said.String())
			}
			ran = true
		case <-time.After(30 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			t.Fatal("it neither ended nor stood still")
		case <-time.After(5 * time.Millisecond):
			_, err := os.Stat(filepath.Join(dir, "hung"))
			hung = err == nil
		}
		if ran {
			break
		}
	}
	if !ran {
		_, open := secrets(t, s.Dir())
		if len(open) > 0 {
			t.Errorf("others can read %v", open)
		}
		s.must(t, syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL))
		if err := <-ended; err == nil {
			t.Error("it was not killed")
		}
	}
	s.must(t, os.RemoveAll(filepath.Join(dir, "hang")))
	// The machine is gone in which the proxy waited for its files, or it has no reports: `down` says so, and takes it away.
	if _, err := Down(t.Context(), c, s.Dir(), own); err != nil && !strings.Contains(err.Error(), "the reports of the proxy") {
		t.Error(err)
	}
	if _, err := Down(t.Context(), c, s.Dir(), own); err != nil {
		t.Errorf("a second time: %v", err)
	}
	if all, _ := secrets(t, s.Dir()); len(all) > 0 {
		t.Errorf("down left %v", all)
	}
	if state := stateOf(t, dir); len(state.Containers)+len(state.Networks) > 0 {
		t.Errorf("down left %+v", state)
	}
	return ran
}

// The file with the agent's key is gone while the agent still runs.
func TestTheKeyOfAnAgentThatRuns(t *testing.T) {
	s, c, dir := onContainer(t)
	started(t, s, c)
	config, seen := filepath.Join(t.TempDir(), "run.yml"), filepath.Join(t.TempDir(), "seen")
	s.must(t, os.WriteFile(config, []byte("the config"), 0o600))
	action(t, dir, "agent:1", `ls -A '`+filepath.Join(s.Dir(), privateDir)+`' > '`+seen+`'`)
	if code, err := s.RunAgent(t.Context(), config, io.Discard); err != nil || code != 0 {
		t.Fatalf("%d, %v", code, err)
	}
	if left := text(t, seen); left != "" {
		t.Errorf("while it ran there was %q", left)
	}
}

// An image can hold a link that leads out of the folder. Nothing behind it is read or changed, and nothing of the copy is used.
func TestLinksInAnImage(t *testing.T) {
	outside := t.TempDir()
	file := filepath.Join(outside, "file")
	unchanged := func(t *testing.T) {
		t.Helper()
		for name, want := range map[string]fs.FileMode{outside: 0o755, file: 0o644} {
			if info, err := os.Stat(name); err != nil || info.Mode().Perm() != want {
				t.Errorf("%s outside has the mode %v, %v", name, info.Mode(), err)
			}
		}
	}
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, link := range map[string]string{"to a file": `ln -s '` + file + `' "$AT/link"`, "to a folder": `ln -s '` + outside + `' "$AT/link"`, "in a folder": `mkdir "$AT/a"; ln -s '` + file + `' "$AT/a/link"`,
		"itself": `rmdir "$AT"; ln -s '` + outside + `' "$AT"`, "a pipe": `mkfifo "$AT/pipe"`} {
		refused := func(t *testing.T, err error, to string) {
			t.Helper()
			if err == nil || !strings.Contains(err.Error(), "is a link or no regular file") {
				t.Errorf("got %v", err)
			}
			if entries, _ := os.ReadDir(to); len(entries) > 0 {
				t.Errorf("it is used: %v", entries)
			}
			unchanged(t)
		}
		t.Run("credentials, "+name, func(t *testing.T) {
			s, c, dir := onContainer(t)
			action(t, dir, "emu:1", `AT="$ROOTFS/creds"; mkdir -p "$AT"; `+link)
			s.must(t, c.RunEmulator(t.Context(), Emulator{Name: "e", Image: "emu:1"}))
			to := filepath.Join(s.Dir(), "creds")
			refused(t, c.Credentials(t.Context(), "e", to), to)
		})
		t.Run("copy with container, "+name, func(t *testing.T) {
			_, c, dir := onContainer(t)
			action(t, dir, "emu:1", `AT="$ROOTFS/contract"; mkdir -p "$AT"; `+link)
			to := filepath.Join(t.TempDir(), "contract")
			refused(t, c.CopyOut(t.Context(), Copy{Name: "c", Start: own, Image: "emu:1", From: "/contract/.", To: to}), to)
		})
		if name == "itself" {
			continue // docker follows that one in the image, for the /. behind it
		}
		t.Run("copy with docker, "+name, func(t *testing.T) {
			d := fakeDocker(t, `[ "$1" = cp ] || exit 0; AT="$3"; `+link)
			to := filepath.Join(t.TempDir(), "contract")
			refused(t, d.CopyOut(t.Context(), Copy{Name: "c", Start: own, Image: "emu:1", From: "/contract/.", To: to}), to)
		})
	}
	t.Run("one file with docker", func(t *testing.T) {
		d := fakeDocker(t, `[ "$1" = cp ] || exit 0; ln -s '`+file+`' "$3"`)
		to := filepath.Join(t.TempDir(), "harness")
		err := d.CopyOut(t.Context(), Copy{Name: "c", Start: own, Image: "harness:1", From: "/harness", To: to})
		if _, there := os.Lstat(to); err == nil || there == nil {
			t.Errorf("got %v, and the file: %v", err, there)
		}
	})
}

// The container of a copy has the label of its start before anything is copied, and one of a copy that was killed is no
// hindrance for the next.
func TestTheContainerOfACopy(t *testing.T) {
	of := Copy{Name: ContainerPrefix + "copy-" + own, Start: own, Image: "emu:1", From: "/contract/.", To: filepath.Join(t.TempDir(), "contract")}
	s, c, dir := onContainer(t)
	action(t, dir, "emu:1", `mkdir -p "$ROOTFS/contract"`)
	_, err := c.Run(t.Context(), "run", "--detach", "--name", of.Name, "emu:1")
	s.must(t, err)
	_ = calls(t, dir)
	s.must(t, c.CopyOut(t.Context(), of))
	if all := strings.Join(calls(t, dir), "\n"); !strings.Contains(all, " --name "+of.Name+" --label "+StartLabel+"="+own+" ") {
		t.Errorf("container did\n%s", all)
	}
	log := filepath.Join(t.TempDir(), "log")
	s.must(t, fakeDocker(t, `echo "$*" >> `+log).CopyOut(t.Context(), of))
	if all := text(t, log); !strings.HasPrefix(all, "container rm --force --volumes "+of.Name+"\ncreate --name "+of.Name+" --label "+StartLabel+"="+own+" emu:1\ncp ") {
		t.Errorf("docker did\n%s", all)
	}
}

// Whatever a run of the plugin left when it was killed is gone with the next one, and with the stack.
func TestWorkDir(t *testing.T) {
	s := stackAt(t.TempDir(), Container{})
	for range 2 {
		dir, err := s.WorkDir(false)
		s.must(t, err)
		if entries, err := os.ReadDir(dir); err != nil || len(entries) > 0 {
			t.Errorf("%v, %v", entries, err)
		}
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("%v, %v", info, err)
		}
		s.must(t, os.WriteFile(filepath.Join(dir, "run.yml"), []byte("agent-secret"), 0o600))
	}
	if dir, err := s.WorkDir(true); err != nil || dir != s.Dir() {
		t.Errorf("one that stays: %s, %v", dir, err)
	}
	s.must(t, CleanSecrets(s.Dir()))
	if all, _ := secrets(t, s.Dir()); len(all) > 0 {
		t.Errorf("left: %v", all)
	}
}
