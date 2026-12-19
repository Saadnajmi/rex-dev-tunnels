//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func isWindows() bool { return false }

func stateDir() (string, error) {
	var dir string
	if override := os.Getenv("REX_DEVTUNNEL_STATE_DIR"); override != "" {
		dir = override
	} else if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		dir = filepath.Join(xdg, "rex", "devtunnel")
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".config", "rex", "devtunnel")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	_ = os.Chmod(dir, 0o700)
	return dir, nil
}

func chmodPrivate(path string) {
	_ = os.Chmod(path, 0o600)
}

type FileLock struct {
	f *os.File
}

func acquireFileLock(path string) (*FileLock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return &FileLock{f: f}, nil
}

func (l *FileLock) Release() {
	if l == nil || l.f == nil {
		return
	}
	_ = syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	_ = l.f.Close()
	l.f = nil
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	// Reap zombie if it is a direct child of this process.
	var ws syscall.WaitStatus
	if wpid, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil); err == nil && wpid == pid {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func isHelperPID(pid int) bool {
	if !pidAlive(pid) {
		return false
	}
	r := defaultRunCLI([]string{"ps", "-o", "command=", "-p", strconv.Itoa(pid)}, 3*time.Second)
	return r.ExitCode == 0 && (strings.Contains(r.Stdout, "rex-dev-tunnel") || strings.Contains(r.Stdout, "rex_dev_tunnel.py"))
}

func terminatePID(pid int, timeout time.Duration, requireHelper bool) {
	if pid <= 0 || !pidAlive(pid) {
		return
	}
	if requireHelper && !isHelperPID(pid) {
		return
	}
	if pgid, err := syscall.Getpgid(pid); err == nil && pgid > 0 {
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
	} else {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !pidAlive(pid) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	if pgid, err := syscall.Getpgid(pid); err == nil && pgid > 0 {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	} else {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

func configureCLICmd(_ *exec.Cmd) {}

func configureChildCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func spawnDetached(argv []string) (int, error) {
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	defer devNull.Close()

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	return cmd.Process.Pid, nil
}

type ChildJob struct{}

func newChildJob() (*ChildJob, error)        { return &ChildJob{}, nil }
func (j *ChildJob) Assign(_ *exec.Cmd) error { return nil }
func (j *ChildJob) Close()                   {}
