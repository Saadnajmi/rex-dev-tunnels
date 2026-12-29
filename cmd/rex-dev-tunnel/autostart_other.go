//go:build !darwin

package main

func autostartInstall([]string) error { return errAutostartUnsupported }
func autostartRemove() error          { return nil }
func autostartEnabled() (bool, error) { return false, errAutostartUnsupported }
