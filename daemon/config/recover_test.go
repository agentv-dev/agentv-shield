package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoverDamagedSettings(t *testing.T) {
	for name, damage := range map[string]string{"empty (power cut)": "", "not yaml": "\x00\x01{{{", "no token": "hook_addr: 127.0.0.1:1\n"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			c, note, err := LoadOrRecover(dir)
			if err != nil || note != "" {
				t.Fatalf("first start: %q %v", note, err)
			}
			c.RetentionDays = 42
			if err := Save(dir, c); err != nil {
				t.Fatal(err)
			}
			if _, _, err := LoadOrRecover(dir); err != nil { // a good start keeps a copy
				t.Fatal(err)
			}
			if err := os.WriteFile(path(dir), []byte(damage), 0o600); err != nil {
				t.Fatal(err)
			}
			got, note, err := LoadOrRecover(dir)
			if err != nil || !strings.Contains(note, "restored") || got.HookToken != c.HookToken || got.RetentionDays != 42 {
				t.Fatalf("not restored: %q %v", note, err)
			}
			if m, _ := filepath.Glob(path(dir) + ".damaged-*"); len(m) != 1 {
				t.Fatalf("damaged file not kept: %v", m)
			}
			// With no good copy either, it starts fresh and says so.
			_ = os.Remove(path(dir) + goodSuffix)
			_ = os.WriteFile(path(dir), []byte(damage), 0o600)
			got, note, err = LoadOrRecover(dir)
			if err != nil || len(got.HookToken) < 32 || !strings.Contains(note, "reset") {
				t.Fatalf("not reset: %q %v", note, err)
			}
		})
	}
}
