package main

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

// dropFromUserPath removes dir from the user's PATH, keeping its value type.
func dropFromUserPath(dir string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, "Environment", registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	old, typ, err := k.GetStringValue("Path")
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	v := withoutPathEntry(old, dir)
	if v == old {
		return nil
	}
	if typ == registry.EXPAND_SZ {
		return k.SetExpandStringValue("Path", v)
	}
	return k.SetStringValue("Path", v)
}
