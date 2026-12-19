package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestBackgroundCLIHasNoConsoleWindow(t *testing.T) {
	const fixture = "REX_DEVTUNNEL_CONSOLE_FIXTURE"
	getConsoleWindow := kernel32.NewProc("GetConsoleWindow")
	hasWindow := func() bool {
		hwnd, _, _ := getConsoleWindow.Call()
		return hwnd != 0
	}

	switch os.Getenv(fixture) {
	case "probe":
		fmt.Printf("console window: %t\n", hasWindow())
	case "supervisor":
		if hasWindow() {
			t.Fatal("fixture supervisor started with a console window")
		}
		t.Setenv(fixture, "probe")
		result := defaultRunCLI([]string{os.Args[0], "-test.run=^TestBackgroundCLIHasNoConsoleWindow$"}, 5*time.Second)
		if result.ExitCode != 0 || !strings.Contains(result.Stdout, "console window: false") {
			t.Fatalf("background CLI should run without a console window: %+v", result)
		}
	default:
		cmd := exec.Command(os.Args[0], "-test.run=^TestBackgroundCLIHasNoConsoleWindow$")
		cmd.Env = append(os.Environ(), fixture+"=supervisor")
		const detachedProcess = 0x00000008
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detachedProcess}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("console-less supervisor failed: %v\n%s", err, output)
		}
	}
}
