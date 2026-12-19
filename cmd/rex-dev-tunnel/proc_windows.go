//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess          = kernel32.NewProc("OpenProcess")
	procGetExitCodeProcess   = kernel32.NewProc("GetExitCodeProcess")
	procQueryFullImageNameW  = kernel32.NewProc("QueryFullProcessImageNameW")
	procCloseHandle          = kernel32.NewProc("CloseHandle")
	procCreateJobObjectW     = kernel32.NewProc("CreateJobObjectW")
	procSetInfoJobObject     = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJob   = kernel32.NewProc("AssignProcessToJobObject")
	procLockFileEx           = kernel32.NewProc("LockFileEx")
	procUnlockFileEx         = kernel32.NewProc("UnlockFileEx")
)

func isWindows() bool { return true }

func stateDir() (string, error) {
	var dir string
	if override := os.Getenv("REX_DEVTUNNEL_STATE_DIR"); override != "" {
		dir = override
	} else if base := os.Getenv("LOCALAPPDATA"); base != "" {
		dir = filepath.Join(base, "rex-devtunnel")
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, "AppData", "Local", "rex-devtunnel")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

func chmodPrivate(_ string) {}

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
	var ol syscall.Overlapped
	const lockfileExclusiveLock = 0x00000002
	r1, _, e1 := procLockFileEx.Call(f.Fd(), lockfileExclusiveLock, 0, 1, 0, uintptr(unsafe.Pointer(&ol)))
	if r1 == 0 {
		_ = f.Close()
		return nil, e1
	}
	return &FileLock{f: f}, nil
}

func (l *FileLock) Release() {
	if l == nil || l.f == nil {
		return
	}
	var ol syscall.Overlapped
	_, _, _ = procUnlockFileEx.Call(l.f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&ol)))
	_ = l.f.Close()
	l.f = nil
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	const processQueryLimitedInfo = 0x1000
	const stillActive = 259
	h, _, _ := procOpenProcess.Call(processQueryLimitedInfo, 0, uintptr(pid))
	if h == 0 {
		return false
	}
	defer procCloseHandle.Call(h)
	var code uint32
	r1, _, _ := procGetExitCodeProcess.Call(h, uintptr(unsafe.Pointer(&code)))
	return r1 != 0 && code == stillActive
}

func isHelperPID(pid int) bool {
	if !pidAlive(pid) {
		return false
	}
	const processQueryLimitedInfo = 0x1000
	h, _, _ := procOpenProcess.Call(processQueryLimitedInfo, 0, uintptr(pid))
	if h == 0 {
		return false
	}
	defer procCloseHandle.Call(h)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r1, _, _ := procQueryFullImageNameW.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r1 == 0 {
		return false
	}
	base := strings.ToLower(filepath.Base(syscall.UTF16ToString(buf[:size])))
	return strings.Contains(base, "rex-dev-tunnel")
}

func terminatePID(pid int, _ time.Duration, requireHelper bool) {
	if pid <= 0 || !pidAlive(pid) {
		return
	}
	if requireHelper && !isHelperPID(pid) {
		return
	}
	_ = defaultRunCLI([]string{"taskkill", "/PID", strconv.Itoa(pid), "/T", "/F"}, 5*time.Second)
}

func configureCLICmd(cmd *exec.Cmd) {
	const createNoWindow = 0x08000000
	// A console executable started by a detached supervisor otherwise opens a window.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
}

func configureChildCmd(cmd *exec.Cmd) {
	const createNewProcessGroup = 0x00000200
	configureCLICmd(cmd)
	cmd.SysProcAttr.CreationFlags |= createNewProcessGroup
}

func spawnDetached(argv []string) (int, error) {
	const (
		createNewProcessGroup = 0x00000200
		detachedProcess       = 0x00000008
		createNoWindow        = 0x08000000
	)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNewProcessGroup | detachedProcess | createNoWindow,
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	return cmd.Process.Pid, nil
}

type jobObjectBasicLimitInfo struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInfo struct {
	BasicLimitInformation jobObjectBasicLimitInfo
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

type ChildJob struct {
	handle uintptr
}

func newChildJob() (*ChildJob, error) {
	h, _, err := procCreateJobObjectW.Call(0, 0)
	if h == 0 {
		return nil, fmt.Errorf("CreateJobObjectW failed: %w", err)
	}
	var info jobObjectExtendedLimitInfo
	info.BasicLimitInformation.LimitFlags = 0x00002000 // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	const jobObjectExtendedLimitInformation = 9
	r1, _, err := procSetInfoJobObject.Call(h, jobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	if r1 == 0 {
		_, _, _ = procCloseHandle.Call(h)
		return nil, fmt.Errorf("SetInformationJobObject failed: %w", err)
	}
	return &ChildJob{handle: h}, nil
}

func (j *ChildJob) Assign(cmd *exec.Cmd) error {
	if j == nil || j.handle == 0 || cmd == nil || cmd.Process == nil {
		return nil
	}
	const processAllAccess = 0x001F0FFF
	ph, _, err := procOpenProcess.Call(processAllAccess, 0, uintptr(cmd.Process.Pid))
	if ph == 0 {
		_ = cmd.Process.Kill()
		return fmt.Errorf("OpenProcess for job assignment failed: %w", err)
	}
	defer procCloseHandle.Call(ph)
	r1, _, err := procAssignProcessToJob.Call(j.handle, ph)
	if r1 == 0 {
		_ = cmd.Process.Kill()
		return fmt.Errorf("AssignProcessToJobObject failed: %w", err)
	}
	return nil
}

func (j *ChildJob) Close() {
	if j != nil && j.handle != 0 {
		_, _, _ = procCloseHandle.Call(j.handle)
		j.handle = 0
	}
}
