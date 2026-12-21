//go:build windows

package service

import (
	"golang.org/x/sys/windows/registry"
)

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func installWindows(exe string) (string, error) {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()
	return `HKCU\` + runKey + `\AgentVShield`, k.SetStringValue("AgentVShield", `"`+exe+`"`)
}

func uninstallWindows() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	if err := k.DeleteValue("AgentVShield"); err != nil && err != registry.ErrNotExist {
		return err
	}
	return nil
}
