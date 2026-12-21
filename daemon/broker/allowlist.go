package broker

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/agentv-dev/agentv-shield/event"
)

// Entry is an "Always allow" exception: rule RuleID does not pause (or
// warn) for Target (exact, redacted form) — or, if Target is empty, for
// anything in Workspace. An empty Workspace means everywhere.
type Entry struct {
	ID        string    `json:"id"`
	RuleID    string    `json:"rule_id"`
	Target    string    `json:"target,omitempty"`
	Workspace string    `json:"workspace,omitempty"`
	Created   time.Time `json:"created"`
	MAC       string    `json:"mac"`
}

func (e Entry) payload() []byte {
	return []byte(strings.Join([]string{"v1", e.ID, e.RuleID, e.Target, e.Workspace, e.Created.UTC().Format(time.RFC3339Nano)}, "\x00"))
}

// AllowList is persisted as JSON; every entry carries an HMAC under a key
// held in the OS keystore, so entries written by anything other than
// agentvd (e.g. an agent editing the file) are ignored and reported.
type AllowList struct {
	mu      sync.RWMutex
	path    string
	key     []byte
	entries []Entry
	// Rejected counts entries ignored at load because their MAC failed.
	Rejected int
}

// LoadAllowList reads path (missing file = empty list).
func LoadAllowList(path string, key []byte) (*AllowList, error) {
	a := &AllowList{path: path, key: key}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return a, nil
	}
	if err != nil {
		return nil, err
	}
	var all []Entry
	if err := json.Unmarshal(b, &all); err != nil {
		slog.Warn("allowlist unreadable; ignoring it", "path", path, "err", err)
		a.Rejected = -1
		return a, nil
	}
	for _, e := range all {
		if hmac.Equal([]byte(e.MAC), []byte(a.mac(e))) && (e.Target != "" || e.Workspace != "") {
			a.entries = append(a.entries, e)
		} else {
			a.Rejected++
		}
	}
	if a.Rejected > 0 {
		slog.Warn("allowlist entries with invalid signatures ignored (edited outside AgentV Shield?)", "count", a.Rejected)
	}
	return a, nil
}

func (a *AllowList) mac(e Entry) string {
	m := hmac.New(sha256.New, a.key)
	m.Write(e.payload())
	return hex.EncodeToString(m.Sum(nil))
}

// ErrTooBroad rejects an entry with neither a target nor a workspace,
// which would silence a rule everywhere.
var ErrTooBroad = errors.New("an always-allow entry needs a target or a workspace")

// Add stores a new entry (duplicates are ignored).
func (a *AllowList) Add(e Entry) error {
	if e.Target == "" && e.Workspace == "" {
		return ErrTooBroad
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range a.entries {
		if x.RuleID == e.RuleID && x.Target == e.Target && x.Workspace == e.Workspace {
			return nil
		}
	}
	e.ID = event.NewID()
	e.Created = time.Now().UTC()
	e.MAC = a.mac(e)
	a.entries = append(a.entries, e)
	if err := a.save(); err != nil {
		a.entries = a.entries[:len(a.entries)-1]
		return err
	}
	return nil
}

// Remove deletes the entry with id. It reports whether the entry existed.
func (a *AllowList) Remove(id string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, e := range a.entries {
		if e.ID == id {
			next := append(append([]Entry(nil), a.entries[:i]...), a.entries[i+1:]...)
			old := a.entries
			a.entries = next
			if err := a.save(); err != nil {
				a.entries = old
				return true, err
			}
			return true, nil
		}
	}
	return false, nil
}

// List returns a copy of the entries.
func (a *AllowList) List() []Entry {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return append([]Entry(nil), a.entries...)
}

// Allowed reports whether rule ruleID is excepted for target in workspace.
func (a *AllowList) Allowed(ruleID, target, workspace string) (string, bool) {
	if a == nil {
		return "", false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, e := range a.entries {
		if e.RuleID != ruleID || (e.Target == "" && e.Workspace == "") {
			continue
		}
		if e.Workspace != "" && !strings.EqualFold(e.Workspace, workspace) {
			continue
		}
		if e.Target != "" && e.Target != target {
			continue
		}
		return e.ID, true
	}
	return "", false
}

func (a *AllowList) save() error {
	if a.path == "" {
		return nil
	}
	b, err := json.MarshalIndent(a.entries, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		return err
	}
	tmp := a.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.path)
}
