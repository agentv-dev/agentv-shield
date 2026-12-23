//go:build !linux

package proctree

func environ(uint32, []string) map[string]string { return nil }
