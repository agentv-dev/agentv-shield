package safepath

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestLocal(t *testing.T) {
	win := runtime.GOOS == "windows"
	for p, want := range map[string]bool{
		"": false, "a\x00b": false, `C:\work\app`: true, "/work/app": true, "relative/x": true,
		`\\evil\share\x`: !win, `//evil/share/x`: !win, `\/evil\share`: !win,
		`\\?\UNC\evil\share`: !win, `\\.\pipe\x`: !win, `\??\UNC\evil\share`: !win,
		`\\wsl$\Ubuntu\home`: true, `\\wsl.localhost\Ubuntu\home`: true, `\\wsl.localhost.evil\x`: !win,
	} {
		if got := Local(p); got != want {
			t.Errorf("Local(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestReadSmall(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "f")
	if err := os.WriteFile(f, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadSmall(f, 5); err != nil || string(b) != "hello" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := ReadSmall(f, 4); !errors.Is(err, ErrRefused) {
		t.Fatalf("too large: %v", err)
	}
	if _, err := ReadSmall(d, 100); !errors.Is(err, ErrRefused) {
		t.Fatalf("directory: %v", err)
	}
}
