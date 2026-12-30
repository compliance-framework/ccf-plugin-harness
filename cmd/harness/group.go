package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
	"unsafe"
)

// groupPatience is how long the processes of a command have to end after a SIGTERM.
const groupPatience = 2 * time.Second

// runGroup runs a command in a process group of its own, and ends whatever is left of the group when the
// command has ended, so that nothing which it started outlives the run. Interrupting the harness ends
// the group; one from the terminal reaches the command itself, which has the terminal meanwhile.
func runGroup(cmd *exec.Cmd, stdin io.Reader) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if f, ok := stdin.(*os.File); ok {
		if own, err := foreground(f, 0); err == nil && own == syscall.Getpgrp() {
			cmd.SysProcAttr.Foreground, cmd.SysProcAttr.Ctty = true, int(f.Fd())
			defer func() {
				signal.Ignore(syscall.SIGTTOU) // a group in the background may not take the terminal otherwise
				_, _ = foreground(f, own)
				signal.Reset(syscall.SIGTTOU)
			}()
		}
	}
	cmd.Stdin = stdin
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = groupPatience // also for a child that keeps the output open
	if err := cmd.Start(); err != nil {
		return err
	}
	err := cmd.Wait()
	endGroup(cmd.Process.Pid)
	if errors.Is(err, exec.ErrWaitDelay) {
		return nil // the command itself ended well
	}
	return err
}

func endGroup(group int) {
	if syscall.Kill(-group, syscall.SIGTERM) != nil {
		return // there is nobody left
	}
	for end := time.Now().Add(groupPatience); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if syscall.Kill(-group, 0) != nil {
			return
		}
	}
	_ = syscall.Kill(-group, syscall.SIGKILL)
}

// foreground gives the process group that has a terminal, or gives the terminal to one. The error says
// that the file is no terminal of this session.
func foreground(terminal *os.File, group int) (int, error) {
	request := uintptr(syscall.TIOCGPGRP)
	if group != 0 {
		request = syscall.TIOCSPGRP
	}
	value := int32(group)
	if _, _, err := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), request, uintptr(unsafe.Pointer(&value))); err != 0 {
		return 0, err
	}
	return int(value), nil
}
