//go:build windows

package service

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

var runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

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

const trayRunValue = "AgentVShieldTray"

// Variables so that tests can use keys of their own.
var (
	trayAppKey    = `Software\Classes\AppUserModelId\` + TrayAppID
	startMenuLink = filepath.Join(os.Getenv("APPDATA"), "Microsoft", "Windows", "Start Menu", "Programs", "AgentV Shield.lnk")
)

func installTrayWindows(exe string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetStringValue(trayRunValue, `"`+exe+`"`); err != nil {
		return err
	}
	a, _, err := registry.CreateKey(registry.CURRENT_USER, trayAppKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer a.Close()
	return a.SetStringValue("DisplayName", "AgentV Shield")
}

func uninstallTrayWindows() error {
	if k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE); err == nil {
		defer k.Close()
		if err := k.DeleteValue(trayRunValue); err != nil && err != registry.ErrNotExist {
			return err
		}
	}
	if err := registry.DeleteKey(registry.CURRENT_USER, trayAppKey); err != nil && err != registry.ErrNotExist {
		return err
	}
	// The Start menu entry made by install.ps1.
	return removeIfExists(startMenuLink)
}
