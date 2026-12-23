//go:build !windows

package service

import "errors"

func installWindows(string) (string, error) { return "", errors.New("not windows") }
func uninstallWindows() error               { return errors.New("not windows") }
func installTrayWindows(string) error       { return errors.New("not windows") }
func uninstallTrayWindows() error           { return errors.New("not windows") }
