package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	initStartMark = "-- >>> devtunnel >>>"
	initEndMark   = "-- <<< devtunnel <<<"
)

func rexConfigDir() (string, error) {
	if isWindows() {
		if appdata := os.Getenv("APPDATA"); appdata != "" {
			return filepath.Join(appdata, "rex"), nil
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "AppData", "Roaming", "rex"), nil
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "rex"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "rex"), nil
}

func stripManagedInitBlock(content string) string {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var out []string
	skip := false
	for _, line := range lines {
		if line == initStartMark {
			skip = true
			continue
		}
		if line == initEndMark {
			skip = false
			continue
		}
		if !skip && line != `require("devtunnel")` {
			out = append(out, line)
		}
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n")
}

func copyFile(src, dst string, perm os.FileMode) error {
	srcAbs, _ := filepath.Abs(src)
	dstAbs, _ := filepath.Abs(dst)
	if srcAbs == dstAbs {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if !isWindows() {
		_ = os.Chmod(tmpName, perm)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func cmdInstall(srcDir, rexBin string) map[string]any {
	cfgDir, err := rexConfigDir()
	if err != nil {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	pluginDir := filepath.Join(cfgDir, "plugins", "devtunnel")
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		return map[string]any{"ok": false, "message": err.Error()}
	}

	binName := "rex-dev-tunnel"
	if isWindows() {
		binName = "rex-dev-tunnel.exe"
	}
	if selfExe, err := os.Executable(); err == nil {
		if err := copyFile(selfExe, filepath.Join(pluginDir, binName), 0o700); err != nil {
			return map[string]any{"ok": false, "message": err.Error()}
		}
	}
	if srcDir != "" {
		if err := copyFile(filepath.Join(srcDir, "plugin", "init.lua"), filepath.Join(pluginDir, "init.lua"), 0o600); err != nil {
			return map[string]any{"ok": false, "message": err.Error()}
		}
	}
	_ = os.Remove(filepath.Join(cfgDir, "devtunnel.lua"))
	_ = os.Remove(filepath.Join(pluginDir, "rex_dev_tunnel.py"))

	initLua := filepath.Join(cfgDir, "init.lua")
	existing := ""
	if raw, err := os.ReadFile(initLua); err == nil {
		existing = stripManagedInitBlock(string(raw))
	} else if !os.IsNotExist(err) {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	luaPath := filepath.Join(pluginDir, "init.lua")
	block := fmt.Sprintf("%s\n-- Managed by rex-dev-tunnel install; `rex-dev-tunnel uninstall` removes it.\ndofile(%q).setup({})\n%s\n", initStartMark, luaPath, initEndMark)
	final := block
	if existing != "" {
		final = existing + "\n\n" + block
	}
	if err := writePrivateBytes(initLua, []byte(final)); err != nil {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	_ = runCLI([]string{rexBin, "config", "reload"}, 10*time.Second)
	return map[string]any{"ok": true, "installed": pluginDir}
}

func writePrivateBytes(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	chmodPrivate(tmpName)
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func cmdUninstall(devtunnelBin, rexBin string) map[string]any {
	_ = cmdUnshare(devtunnelBin, false)
	_ = cmdDisconnect("", true, false)

	cfgDir, err := rexConfigDir()
	if err != nil {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	initLua := filepath.Join(cfgDir, "init.lua")
	if raw, err := os.ReadFile(initLua); err == nil {
		cleaned := stripManagedInitBlock(string(raw))
		if cleaned != "" {
			cleaned += "\n"
		}
		if err := writePrivateBytes(initLua, []byte(cleaned)); err != nil {
			return map[string]any{"ok": false, "message": err.Error()}
		}
	} else if !os.IsNotExist(err) {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	_ = os.RemoveAll(filepath.Join(cfgDir, "plugins", "devtunnel"))
	_ = os.Remove(filepath.Join(cfgDir, "devtunnel.lua"))
	_ = runCLI([]string{rexBin, "config", "reload"}, 10*time.Second)
	return map[string]any{"ok": true, "uninstalled": cfgDir}
}
