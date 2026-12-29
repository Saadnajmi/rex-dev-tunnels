package main

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

const autostartLabel = "com.saadnajmi.rex-dev-tunnels.restore"

func autostartPlistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", autostartLabel+".plist"), nil
}

func launchdDomain() string { return "gui/" + strconv.Itoa(os.Getuid()) }

func autostartPlist(argv []string, path string) []byte {
	esc := func(s string) string {
		var b bytes.Buffer
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + autostartLabel + `</string>
	<key>ProgramArguments</key>
	<array>
`)
	for _, a := range argv {
		fmt.Fprintf(&b, "\t\t<string>%s</string>\n", esc(a))
	}
	b.WriteString(`	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>AbandonProcessGroup</key>
	<true/>
`)
	// Keep the sign-in environment, so the Azure CLI token source can find az.
	if path != "" {
		b.WriteString("\t<key>EnvironmentVariables</key>\n\t<dict>\n\t\t<key>PATH</key>\n\t\t<string>" + esc(path) + "</string>\n\t</dict>\n")
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.Bytes()
}

func autostartInstall(argv []string) error {
	p, err := autostartPlistPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	if err := writePrivateBytes(p, autostartPlist(argv, os.Getenv("PATH"))); err != nil {
		return err
	}
	_ = runCLI([]string{"/bin/launchctl", "bootout", launchdDomain() + "/" + autostartLabel}, 10*time.Second)
	if r := runCLI([]string{"/bin/launchctl", "bootstrap", launchdDomain(), p}, 10*time.Second); r.ExitCode != 0 {
		return fmt.Errorf("launchctl bootstrap failed: %s", firstNonEmpty(r.Stderr, r.Stdout))
	}
	return nil
}

func autostartRemove() error {
	_ = runCLI([]string{"/bin/launchctl", "bootout", launchdDomain() + "/" + autostartLabel}, 10*time.Second)
	p, err := autostartPlistPath()
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func autostartEnabled() (bool, error) {
	p, err := autostartPlistPath()
	if err != nil {
		return false, err
	}
	if _, err := os.Stat(p); err != nil {
		return false, nil
	}
	return runCLI([]string{"/bin/launchctl", "print", launchdDomain() + "/" + autostartLabel}, 5*time.Second).ExitCode == 0, nil
}
