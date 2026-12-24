//go:build !windows

package main

func dropFromUserPath(string) error { return nil }
