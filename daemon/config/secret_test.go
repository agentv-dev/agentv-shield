package config

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

func TestSecretOnNewMachineWithoutKeystore(t *testing.T) {
	keyring.MockInitWithError(errors.New("no keystore"))
	dir := filepath.Join(t.TempDir(), "not", "there", "yet")
	a, ks, err := Secret(dir, "admin-token")
	if err != nil || ks {
		t.Fatalf("keystore=%v err=%v", ks, err)
	}
	if b, _, err := Secret(dir, "admin-token"); err != nil || !bytes.Equal(a, b) {
		t.Fatalf("not the same key the second time: %v", err)
	}
}

func TestSecretWaitsForLockedKeystore(t *testing.T) {
	defer func(d time.Duration) { keystoreWait = d }(keystoreWait)
	keystoreWait = time.Millisecond
	dir := t.TempDir()
	keyring.MockInit()
	if _, ks, err := Secret(dir, "db-key"); err != nil || !ks {
		t.Fatalf("keystore=%v err=%v", ks, err)
	}
	keyring.MockInitWithError(errors.New("locked"))
	if _, _, err := Secret(dir, "db-key"); err == nil {
		t.Fatal("made a new key while the old one was locked away")
	}
	keyring.MockInit() // unlocked but emptied: a new key is right
	if _, _, err := Secret(dir, "db-key"); err != nil {
		t.Fatal(err)
	}
}
