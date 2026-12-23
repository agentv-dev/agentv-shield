// Package store persists events in SQLite (WAL). Metadata columns stay in
// plaintext for fast filtering; the target, details and rule explanations
// are sealed with AES-256-GCM (key held in the OS keystore). Every row is
// linked into a SHA-256 hash chain so deletions or edits are detectable.
package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/agentv-dev/agentv-shield/event"
	"modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  parent_id TEXT,
  schema_version INTEGER NOT NULL,
  ts INTEGER NOT NULL,
  device_id TEXT, user TEXT,
  agent_name TEXT, agent_version TEXT, agent_detected_by TEXT,
  model TEXT, session_id TEXT, workspace TEXT,
  layer TEXT, action_type TEXT, tool TEXT,
  severity TEXT NOT NULL, rule_ids TEXT, decision TEXT,
  decision_latency_ms REAL,
  tokens_in INTEGER, tokens_out INTEGER, cost_usd REAL,
  sealed BLOB NOT NULL,
  prev_hash BLOB NOT NULL,
  hash BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_session ON events(session_id, ts);
CREATE INDEX IF NOT EXISTS events_sev ON events(severity, ts);
CREATE INDEX IF NOT EXISTS events_ws ON events(workspace, ts);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
-- Hosts this device has contacted, as keyed hashes (no plaintext browsing history).
CREATE TABLE IF NOT EXISTS seen_hosts (h TEXT PRIMARY KEY, first_seen INTEGER NOT NULL);
`

// sealedPart is the encrypted portion of a row.
type sealedPart struct {
	Target            string          `json:"target"`
	Details           map[string]any  `json:"details,omitempty"`
	Hits              []event.RuleHit `json:"hits,omitempty"`
	Redactions        map[string]int  `json:"redactions,omitempty"`
	Fingerprints      []string        `json:"fingerprints,omitempty"`
	CaptureConfidence string          `json:"capture_confidence,omitempty"`
}

// MaxDetailString caps any single string stored in details (privacy + size).
const MaxDetailString = 2048

type Store struct {
	path      string
	db        *sql.DB
	aead      cipher.AEAD
	ch        chan *event.Event
	wg        sync.WaitGroup
	lastHash  []byte
	hashMu    sync.Mutex // guards lastHash between the writer and Prune
	dropped   atomic.Int64
	written   atomic.Int64
	closeOnce sync.Once
	hostKey   []byte
	// mu guards ch against sends after Close (late events at shutdown).
	mu     sync.RWMutex
	closed bool
	failed atomic.Int64
}

// corrupt reports whether err says the database file itself is damaged.
func corrupt(err error) bool {
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	c := se.Code() & 0xff
	return c == 11 || c == 26 // SQLITE_CORRUPT, SQLITE_NOTADB
}

// suspect marks a database that reported damage while in use.
func suspect(path string) string { return path + ".suspect" }

// OpenOrRecover opens the database, or sets a damaged one aside and starts a
// new one: losing sight of agents would be worse than losing their history.
func OpenOrRecover(path string, key []byte) (s *Store, note string, err error) {
	s, err = Open(path, key)
	if _, serr := os.Stat(suspect(path)); serr == nil && err == nil {
		var res string
		if qerr := s.db.QueryRow(`PRAGMA quick_check(1)`).Scan(&res); qerr == nil && res == "ok" {
			_ = os.Remove(suspect(path))
			return s, "", nil
		}
		s.Close()
	} else if err == nil || !corrupt(err) {
		return s, "", err
	}
	kept := path + ".damaged-" + time.Now().Format("20060102-150405")
	if err := os.Rename(path, kept); err != nil {
		return nil, "", err
	}
	for _, x := range []string{"-wal", "-shm"} {
		if err := os.Rename(path+x, kept+x); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, "", err
		}
	}
	_ = os.Remove(suspect(path))
	s, err = Open(path, key)
	return s, "The activity history was damaged, so a new one was started. The damaged file was kept as " + filepath.Base(kept) + ".", err
}

// Open opens (or creates) the database at path. key must be 32 bytes.
func Open(path string, key []byte) (*Store, error) {
	if len(key) != 32 {
		return nil, errors.New("store: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	for _, p := range []string{"journal_mode(WAL)", "busy_timeout(5000)", "synchronous(NORMAL)", "cache_size(-1024)", "temp_store(FILE)", "mmap_size(0)"} {
		q.Add("_pragma", p)
	}
	db, err := sql.Open("sqlite", "file:"+filepathToURI(path)+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(1)
	db.SetConnMaxIdleTime(time.Minute)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: schema: %w", err)
	}
	hk := sha256.Sum256(append([]byte("agentv-seen-hosts-v1"), key...))
	s := &Store{path: path, db: db, aead: aead, ch: make(chan *event.Event, 8192), lastHash: make([]byte, 32), hostKey: hk[:]}
	var h []byte
	err = db.QueryRow(`SELECT hash FROM events ORDER BY seq DESC LIMIT 1`).Scan(&h)
	if err == nil {
		s.lastHash = h
	} else if !errors.Is(err, sql.ErrNoRows) {
		db.Close()
		return nil, err
	}
	s.wg.Add(1)
	go s.writer()
	return s, nil
}

func filepathToURI(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if len(p) >= 2 && p[1] == ':' {
		p = "/" + p
	}
	return p
}

// Enqueue hands an event to the background writer without blocking.
// Returns false (and counts a drop) if the queue is full.
func (s *Store) Enqueue(e *event.Event) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		s.dropped.Add(1)
		return false
	}
	select {
	case s.ch <- e:
		return true
	default:
		s.dropped.Add(1)
		return false
	}
}

// Failed returns how many events could not be written after retries.
func (s *Store) Failed() int64 { return s.failed.Load() }

// Dropped returns how many events were dropped because the queue was full.
func (s *Store) Dropped() int64 { return s.dropped.Load() }

// Written returns how many events were persisted since Open.
func (s *Store) Written() int64 { return s.written.Load() }

// Flush waits until everything enqueued so far is written (used by tests and shutdown).
func (s *Store) Flush() {
	done := make(chan struct{})
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return
	}
	s.ch <- &event.Event{ID: "\x00flush", Details: map[string]any{"done": done}}
	s.mu.RUnlock()
	<-done
}

func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		close(s.ch)
		s.mu.Unlock()
		s.wg.Wait()
	})
	return s.db.Close()
}

func (s *Store) writer() {
	defer s.wg.Done()
	batch := make([]*event.Event, 0, 256)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	flush := func() {
		if len(batch) == 0 {
			return
		}
		// Transient failures (database busy, disk briefly unavailable) are
		// retried; events are only counted as lost after the last attempt.
		var err error
		for attempt, wait := 0, 100*time.Millisecond; attempt < 4; attempt, wait = attempt+1, wait*4 {
			if err = s.writeBatch(batch); err == nil {
				break
			}
			if attempt < 3 {
				time.Sleep(wait)
			}
		}
		if err != nil {
			s.failed.Add(int64(len(batch)))
			if corrupt(err) {
				_ = os.WriteFile(suspect(s.path), nil, 0o600) // checked at the next start
			}
			slog.Error("store: write batch failed; events lost", "err", err, "events", len(batch))
		}
		batch = batch[:0]
	}
	for {
		select {
		case e, ok := <-s.ch:
			if !ok {
				flush()
				return
			}
			if e.ID == "\x00flush" {
				flush()
				close(e.Details["done"].(chan struct{}))
				continue
			}
			if len(batch) == 0 {
				timer.Reset(50 * time.Millisecond)
			}
			batch = append(batch, e)
			if len(batch) >= 256 {
				flush()
			}
		case <-timer.C:
			flush()
		}
	}
}

func (s *Store) writeBatch(batch []*event.Event) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO events (id,parent_id,schema_version,ts,device_id,user,agent_name,agent_version,agent_detected_by,model,session_id,workspace,layer,action_type,tool,severity,rule_ids,decision,decision_latency_ms,tokens_in,tokens_out,cost_usd,sealed,prev_hash,hash)
	VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	s.hashMu.Lock()
	prev := s.lastHash
	s.hashMu.Unlock()
	for _, e := range batch {
		sealed, err := s.seal(e)
		if err != nil {
			return err
		}
		ruleIDs, _ := json.Marshal(e.RuleIDs)
		ts := e.Timestamp.UnixMilli()
		h := chainHash(prev, e.ID, ts, string(e.ActionType), string(e.Severity), string(e.Decision), sealed)
		if _, err := stmt.Exec(e.ID, e.ParentID, e.SchemaVersion, ts, e.DeviceID, e.User, e.Agent.Name, e.Agent.Version, e.Agent.DetectedBy,
			e.Model, e.SessionID, e.Workspace, string(e.Layer), string(e.ActionType), e.Tool, string(e.Severity), string(ruleIDs), string(e.Decision),
			e.DecisionLatencyMS, e.TokensIn, e.TokensOut, e.CostUSD, sealed, prev, h); err != nil {
			return err
		}
		prev = h
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.hashMu.Lock()
	s.lastHash = prev
	s.hashMu.Unlock()
	s.written.Add(int64(len(batch)))
	return nil
}

func chainHash(prev []byte, id string, ts int64, action, sev, decision string, sealed []byte) []byte {
	h := sha256.New()
	h.Write(prev)
	h.Write([]byte(id))
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(ts))
	h.Write(b[:])
	for _, s := range []string{action, sev, decision} {
		h.Write([]byte{0})
		h.Write([]byte(s))
	}
	sum := sha256.Sum256(sealed)
	h.Write(sum[:])
	return h.Sum(nil)
}

func (s *Store) seal(e *event.Event) ([]byte, error) {
	p := sealedPart{Target: e.Target, Details: capStrings(e.Details), Hits: e.Hits, Redactions: e.Redactions, Fingerprints: e.Fingerprints, CaptureConfidence: e.CaptureConfidence}
	plain, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	// The event id is bound as associated data: a sealed blob cannot be
	// moved to another row without failing authentication.
	return s.aead.Seal(nonce, nonce, plain, []byte(e.ID)), nil
}

func (s *Store) open(id string, sealed []byte) (sealedPart, error) {
	var p sealedPart
	n := s.aead.NonceSize()
	if len(sealed) < n {
		return p, errors.New("sealed blob too short")
	}
	plain, err := s.aead.Open(nil, sealed[:n], sealed[n:], []byte(id))
	if err != nil {
		return p, err
	}
	err = json.Unmarshal(plain, &p)
	return p, err
}

func capStrings(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = capValue(v)
	}
	return out
}

func capValue(v any) any {
	switch x := v.(type) {
	case string:
		if len(x) > MaxDetailString {
			return x[:MaxDetailString] + fmt.Sprintf("…[%d bytes truncated]", len(x)-MaxDetailString)
		}
		return x
	case map[string]any:
		return capStrings(x)
	case []any:
		out := make([]any, 0, len(x))
		for i, y := range x {
			if i >= 100 {
				out = append(out, fmt.Sprintf("…[%d more]", len(x)-100))
				break
			}
			out = append(out, capValue(y))
		}
		return out
	case []string:
		out := make([]any, 0, len(x))
		for _, y := range x {
			out = append(out, capValue(y))
		}
		return out
	}
	return v
}

// Filter selects events for List.
type Filter struct {
	Since       time.Time
	MinSeverity event.Severity
	SessionID   string
	Agent       string
	Workspace   string
	Action      string
	// Under selects events whose workspace is this folder or inside it
	// (an IDE window's workspace folders). Case-insensitive on Windows.
	Under []string
	Limit int
}

// underClause returns a WHERE fragment matching workspaces equal to or
// inside any of dirs, or "" if dirs is empty.
func underClause(dirs []string) (string, []any) {
	var ors []string
	var args []any
	for _, d := range dirs {
		d = strings.TrimRight(strings.TrimSpace(d), `/\`)
		if d == "" {
			continue
		}
		esc := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(d)
		if runtime.GOOS == "windows" {
			// SQLite's LIKE ignores ASCII case already; = needs NOCASE.
			ors = append(ors, `(workspace = ? COLLATE NOCASE OR workspace LIKE ? ESCAPE '!' OR workspace LIKE ? ESCAPE '!')`)
			args = append(args, d, esc+`\%`, esc+"/%")
		} else {
			// Exact, case-sensitive prefix (substr counts characters).
			ors = append(ors, `(workspace = ? OR substr(workspace, 1, ?) = ?)`)
			args = append(args, d, utf8.RuneCountInString(d)+1, d+"/")
		}
	}
	if len(ors) == 0 {
		return "", nil
	}
	return "(" + strings.Join(ors, " OR ") + ")", args
}

// List returns matching events, newest first, decrypted.
func (s *Store) List(f Filter) ([]event.Event, error) {
	var where []string
	var args []any
	if !f.Since.IsZero() {
		where = append(where, "ts >= ?")
		args = append(args, f.Since.UnixMilli())
	}
	switch f.MinSeverity {
	case event.Warn:
		where = append(where, "severity IN ('warn','pause')")
	case event.Pause:
		where = append(where, "severity = 'pause'")
	}
	for col, v := range map[string]string{"session_id": f.SessionID, "agent_name": f.Agent, "workspace": f.Workspace, "action_type": f.Action} {
		if v != "" {
			where = append(where, col+" = ?")
			args = append(args, v)
		}
	}
	if c, a := underClause(f.Under); c != "" {
		where = append(where, c)
		args = append(args, a...)
	}
	q := `SELECT ` + eventCols + ` FROM events`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	f.Limit = min(f.Limit, 10000)
	q += " ORDER BY seq DESC LIMIT ?"
	args = append(args, f.Limit)
	out, _, err := s.query(q, args...)
	return out, err
}

const eventCols = `seq,id,parent_id,schema_version,ts,device_id,user,agent_name,agent_version,agent_detected_by,model,session_id,workspace,layer,action_type,tool,severity,rule_ids,decision,decision_latency_ms,tokens_in,tokens_out,cost_usd,sealed`

// After returns up to limit events stored after sequence number seq,
// oldest first, with the sequence number of the last one (seq if none).
// It is the upload cursor for team sync.
func (s *Store) After(seq int64, limit int) ([]event.Event, int64, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	out, seqs, err := s.query(`SELECT `+eventCols+` FROM events WHERE seq > ? ORDER BY seq ASC LIMIT ?`, seq, limit)
	if err != nil || len(seqs) == 0 {
		return out, seq, err
	}
	return out, seqs[len(seqs)-1], nil
}

func (s *Store) query(q string, args ...any) ([]event.Event, []int64, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []event.Event
	var seqs []int64
	for rows.Next() {
		var e event.Event
		var seq, ts int64
		var ruleIDs string
		var sealed []byte
		var parent, model, ver sql.NullString
		if err := rows.Scan(&seq, &e.ID, &parent, &e.SchemaVersion, &ts, &e.DeviceID, &e.User, &e.Agent.Name, &ver, &e.Agent.DetectedBy, &model, &e.SessionID, &e.Workspace,
			&e.Layer, &e.ActionType, &e.Tool, &e.Severity, &ruleIDs, &e.Decision, &e.DecisionLatencyMS, &e.TokensIn, &e.TokensOut, &e.CostUSD, &sealed); err != nil {
			return nil, nil, err
		}
		seqs = append(seqs, seq)
		e.ParentID, e.Model, e.Agent.Version = parent.String, model.String, ver.String
		e.Timestamp = time.UnixMilli(ts)
		_ = json.Unmarshal([]byte(ruleIDs), &e.RuleIDs)
		p, err := s.open(e.ID, sealed)
		if err != nil {
			e.Target = "«undecryptable: " + err.Error() + "»"
		} else {
			e.Target, e.Details, e.Hits, e.Redactions, e.Fingerprints, e.CaptureConfidence = p.Target, p.Details, p.Hits, p.Redactions, p.Fingerprints, p.CaptureConfidence
		}
		out = append(out, e)
	}
	return out, seqs, rows.Err()
}

// Stats summarises activity since a point in time.
type Stats struct {
	Total   int64            `json:"total"`
	Since   time.Time        `json:"since"`
	BySev   map[string]int64 `json:"by_severity"`
	ByAgent map[string]int64 `json:"by_agent"`
	// LLM usage in the window (from llm_call events).
	LLMCalls  int64              `json:"llm_calls"`
	TokensIn  int64              `json:"tokens_in"`
	TokensOut int64              `json:"tokens_out"`
	CostUSD   float64            `json:"cost_usd"`
	CostBy    map[string]float64 `json:"cost_by_model,omitempty"`
	Sessions  int64              `json:"sessions"`
	LastEvent time.Time          `json:"last_event"`
	AllTime   int64              `json:"all_time"`
	Gateway   int64              `json:"gateway"` // recorded by the network gateway
}

// HostKey is a keyed hash of a hostname, so the seen-hosts table does not
// hold plaintext browsing history.
func (s *Store) HostKey(host string) string {
	m := hmac.New(sha256.New, s.hostKey)
	m.Write([]byte(strings.ToLower(host)))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// SeenHosts loads every host key.
func (s *Store) SeenHosts() (map[string]bool, error) {
	out := map[string]bool{}
	rows, err := s.db.Query(`SELECT h FROM seen_hosts`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var h string
		if rows.Scan(&h) == nil {
			out[h] = true
		}
	}
	return out, rows.Err()
}

// AddSeenHost records a host key (idempotent).
func (s *Store) AddSeenHost(h string) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO seen_hosts(h, first_seen) VALUES(?, ?)`, h, time.Now().UnixMilli())
	return err
}

func (s *Store) Stats(since time.Time) (Stats, error) {
	st := Stats{Since: since, BySev: map[string]int64{}, ByAgent: map[string]int64{}, CostBy: map[string]float64{}}
	ms := since.UnixMilli()
	rows, err := s.db.Query(`SELECT severity, agent_name, COUNT(*) FROM events WHERE ts >= ? GROUP BY severity, agent_name`, ms)
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var sev, agent string
		var n int64
		if err := rows.Scan(&sev, &agent, &n); err != nil {
			rows.Close()
			return st, err
		}
		st.BySev[sev] += n
		st.ByAgent[agent] += n
		st.Total += n
	}
	rows.Close()
	_ = s.db.QueryRow(`SELECT COUNT(DISTINCT session_id) FROM events WHERE ts >= ? AND session_id != ''`, ms).Scan(&st.Sessions)
	if rows, err := s.db.Query(`SELECT model, COUNT(*), COALESCE(SUM(tokens_in),0), COALESCE(SUM(tokens_out),0), COALESCE(SUM(cost_usd),0) FROM events WHERE ts >= ? AND action_type = 'llm_call' GROUP BY model`, ms); err == nil {
		for rows.Next() {
			var model sql.NullString
			var n, ti, to int64
			var c float64
			if rows.Scan(&model, &n, &ti, &to, &c) == nil {
				st.LLMCalls += n
				st.TokensIn += ti
				st.TokensOut += to
				st.CostUSD += c
				if c > 0 {
					st.CostBy[model.String] += c
				}
			}
		}
		rows.Close()
	}
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM events WHERE ts >= ? AND layer = 'proxy'`, ms).Scan(&st.Gateway)
	var last sql.NullInt64
	_ = s.db.QueryRow(`SELECT MAX(ts), COUNT(*) FROM events`).Scan(&last, &st.AllTime)
	if last.Valid {
		st.LastEvent = time.UnixMilli(last.Int64)
	}
	return st, nil
}

// Session summarises one agent session for the timeline picker.
type Session struct {
	ID        string    `json:"id"`
	Agent     string    `json:"agent"`
	Workspace string    `json:"workspace,omitempty"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	Events    int64     `json:"events"`
	Warn      int64     `json:"warn"`
	Pause     int64     `json:"pause"`
	TokensIn  int64     `json:"tokens_in"`
	TokensOut int64     `json:"tokens_out"`
	CostUSD   float64   `json:"cost_usd"`
}

// Sessions lists sessions active since t, newest first. With under set,
// only sessions that touched one of those folders are listed (their
// totals still cover the whole session, LLM calls included).
func (s *Store) Sessions(since time.Time, limit int, under ...string) ([]Session, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	filter, args := "", []any{since.UnixMilli()}
	if c, a := underClause(under); c != "" {
		filter = ` AND session_id IN (SELECT DISTINCT session_id FROM events WHERE ts >= ? AND ` + c + `)`
		args = append(args, since.UnixMilli())
		args = append(args, a...)
	}
	args = append(args, limit)
	rows, err := s.db.Query(`SELECT session_id, MAX(agent_name), MAX(COALESCE(workspace,'')), MIN(ts), MAX(ts), COUNT(*),
		SUM(severity='warn'), SUM(severity='pause'), COALESCE(SUM(tokens_in),0), COALESCE(SUM(tokens_out),0), COALESCE(SUM(cost_usd),0)
		FROM events WHERE ts >= ? AND session_id != '' AND session_id IS NOT NULL`+filter+`
		GROUP BY session_id ORDER BY MAX(ts) DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Session{}
	for rows.Next() {
		var x Session
		var first, last int64
		var agent sql.NullString
		if err := rows.Scan(&x.ID, &agent, &x.Workspace, &first, &last, &x.Events, &x.Warn, &x.Pause, &x.TokensIn, &x.TokensOut, &x.CostUSD); err != nil {
			return nil, err
		}
		x.Agent, x.First, x.Last = agent.String, time.UnixMilli(first), time.UnixMilli(last)
		out = append(out, x)
	}
	return out, rows.Err()
}

// Prune deletes events older than before, oldest first, and records the
// hash the first remaining row links to as the chain anchor, so Verify
// still checks every remaining row. It returns how many rows were removed.
func (s *Store) Prune(before time.Time) (int64, error) {
	s.Flush()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var maxSeq sql.NullInt64
	if err := tx.QueryRow(`SELECT MAX(seq) FROM events WHERE ts < ?`, before.UnixMilli()).Scan(&maxSeq); err != nil || !maxSeq.Valid {
		return 0, err
	}
	// Keep the chain contiguous: prune a prefix by sequence number, never
	// rows in the middle (timestamps of held actions can be out of order).
	var anchor []byte
	err = tx.QueryRow(`SELECT prev_hash FROM events WHERE seq > ? ORDER BY seq LIMIT 1`, maxSeq.Int64).Scan(&anchor)
	if errors.Is(err, sql.ErrNoRows) {
		anchor = s.lastHashSnapshot()
	} else if err != nil {
		return 0, err
	}
	res, err := tx.Exec(`DELETE FROM events WHERE seq <= ?`, maxSeq.Int64)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`INSERT INTO meta(k, v) VALUES('chain_anchor', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, hex.EncodeToString(anchor)); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		_, _ = s.db.Exec(`PRAGMA incremental_vacuum`)
	}
	return n, nil
}

// Clear deletes every stored event at the user's request and leaves no copy
// in the database's free pages or write-ahead log.
func (s *Store) Clear() (int64, error) {
	n, err := s.Prune(time.Now().Add(24 * time.Hour))
	if err != nil {
		return n, err
	}
	for _, q := range []string{`VACUUM`, `PRAGMA wal_checkpoint(TRUNCATE)`} {
		if _, err := s.db.Exec(q); err != nil {
			return n, err
		}
	}
	return n, s.RemoveDamaged(time.Now().Add(time.Hour))
}

// RemoveDamaged deletes set-aside database files last written before t: they
// hold history too, so retention and deletion apply to them.
func (s *Store) RemoveDamaged(before time.Time) error {
	files, err := filepath.Glob(s.path + ".damaged-*")
	for _, f := range files {
		if st, serr := os.Stat(f); serr == nil && st.ModTime().Before(before) {
			err = errors.Join(err, os.Remove(f))
		}
	}
	return err
}

func (s *Store) lastHashSnapshot() []byte {
	s.hashMu.Lock()
	defer s.hashMu.Unlock()
	return append([]byte(nil), s.lastHash...)
}

// VerifyResult reports the outcome of a hash-chain check.
type VerifyResult struct {
	Rows     int64  `json:"rows"`
	OK       bool   `json:"ok"`
	BrokenAt int64  `json:"broken_at_seq,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// Verify walks the hash chain and the AEAD seal of every row.
func (s *Store) Verify() (VerifyResult, error) {
	rows, err := s.db.Query(`SELECT seq,id,ts,action_type,severity,decision,sealed,prev_hash,hash FROM events ORDER BY seq`)
	if err != nil {
		return VerifyResult{}, err
	}
	defer rows.Close()
	res := VerifyResult{OK: true}
	prev := make([]byte, 32)
	// After retention pruning the chain starts at a recorded anchor: the
	// hash the first remaining row links to.
	var anchor string
	if err := s.db.QueryRow(`SELECT v FROM meta WHERE k = 'chain_anchor'`).Scan(&anchor); err == nil {
		if b, err := hex.DecodeString(anchor); err == nil && len(b) == 32 {
			prev = b
		}
	}
	for rows.Next() {
		var seq, ts int64
		var id, action, sev, decision string
		var sealed, ph, h []byte
		if err := rows.Scan(&seq, &id, &ts, &action, &sev, &decision, &sealed, &ph, &h); err != nil {
			return res, err
		}
		res.Rows++
		if string(ph) != string(prev) {
			return VerifyResult{Rows: res.Rows, BrokenAt: seq, Reason: "previous-hash link broken (row missing or reordered)"}, nil
		}
		if string(chainHash(prev, id, ts, action, sev, decision, sealed)) != string(h) {
			return VerifyResult{Rows: res.Rows, BrokenAt: seq, Reason: "row content does not match its hash (edited)"}, nil
		}
		if _, err := s.open(id, sealed); err != nil {
			return VerifyResult{Rows: res.Rows, BrokenAt: seq, Reason: "sealed data failed authentication"}, nil
		}
		prev = h
	}
	return res, rows.Err()
}
