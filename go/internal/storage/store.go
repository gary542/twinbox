package storage

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// DomainTables are the 11 domain tables included in state inspection and diffing.
var DomainTables = []string{
	"github_repos",
	"github_issues",
	"github_comments",
	"github_pulls",
	"slack_channels",
	"slack_messages",
	"stripe_customers",
	"stripe_charges",
	"stripe_refunds",
	"linear_issues",
	"custom_records",
}

const schemaSQL = `
CREATE TABLE IF NOT EXISTS github_repos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner TEXT NOT NULL,
  name TEXT NOT NULL,
  full_name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  default_branch TEXT NOT NULL DEFAULT 'main',
  private INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS github_issues (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner TEXT NOT NULL,
  repo TEXT NOT NULL,
  number INTEGER NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'open',
  labels_json TEXT NOT NULL DEFAULT '[]',
  author TEXT NOT NULL DEFAULT 'octocat',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(owner, repo, number)
);

CREATE TABLE IF NOT EXISTS github_comments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner TEXT NOT NULL,
  repo TEXT NOT NULL,
  issue_number INTEGER NOT NULL,
  body TEXT NOT NULL,
  author TEXT NOT NULL DEFAULT 'twinbox-agent',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS github_pulls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner TEXT NOT NULL,
  repo TEXT NOT NULL,
  number INTEGER NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  head TEXT NOT NULL DEFAULT 'feature',
  base TEXT NOT NULL DEFAULT 'main',
  state TEXT NOT NULL DEFAULT 'open',
  merged INTEGER NOT NULL DEFAULT 0,
  merged_at TEXT,
  author TEXT NOT NULL DEFAULT 'octocat',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(owner, repo, number)
);

CREATE TABLE IF NOT EXISTS slack_channels (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  topic TEXT NOT NULL DEFAULT '',
  is_private INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS slack_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  channel_id TEXT NOT NULL,
  ts TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL DEFAULT 'U_AGENT',
  text TEXT NOT NULL,
  thread_ts TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stripe_customers (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stripe_charges (
  id TEXT PRIMARY KEY,
  customer_id TEXT NOT NULL DEFAULT '',
  amount INTEGER NOT NULL,
  amount_refunded INTEGER NOT NULL DEFAULT 0,
  currency TEXT NOT NULL DEFAULT 'usd',
  status TEXT NOT NULL DEFAULT 'succeeded',
  description TEXT NOT NULL DEFAULT '',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stripe_refunds (
  id TEXT PRIMARY KEY,
  charge_id TEXT NOT NULL,
  amount INTEGER NOT NULL,
  currency TEXT NOT NULL DEFAULT 'usd',
  reason TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'succeeded',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS linear_issues (
  id TEXT PRIMARY KEY,
  identifier TEXT NOT NULL UNIQUE,
  team_key TEXT NOT NULL DEFAULT 'ENG',
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'Todo',
  priority INTEGER NOT NULL DEFAULT 2,
  assignee TEXT NOT NULL DEFAULT '',
  labels_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS custom_records (
  twin TEXT NOT NULL,
  entity TEXT NOT NULL,
  id TEXT NOT NULL,
  data_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (twin, entity, id)
);

CREATE TABLE IF NOT EXISTS traces (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL DEFAULT '',
  timestamp_ms INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  twin TEXT NOT NULL,
  method TEXT NOT NULL,
  operation TEXT NOT NULL,
  request_json TEXT NOT NULL DEFAULT '{}',
  response_json TEXT NOT NULL DEFAULT '{}',
  status_code INTEGER NOT NULL DEFAULT 200,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  chaos_applied TEXT NOT NULL DEFAULT '',
  policy_decision TEXT NOT NULL DEFAULT 'allow',
  policy_rule_id TEXT NOT NULL DEFAULT '',
  policy_message TEXT NOT NULL DEFAULT '',
  prev_hash TEXT NOT NULL DEFAULT '',
  entry_hash TEXT NOT NULL DEFAULT '',
  agent_id TEXT NOT NULL DEFAULT 'default',
  agent_role TEXT NOT NULL DEFAULT '',
  delegator_id TEXT NOT NULL DEFAULT '',
  delegator_role TEXT NOT NULL DEFAULT '',
  workflow_id TEXT NOT NULL DEFAULT 'default'
);

CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY,
  scenario_name TEXT NOT NULL,
  status TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  summary_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS budget_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ledger_key TEXT NOT NULL,
  request_id TEXT NOT NULL DEFAULT '',
  amount REAL NOT NULL,
  ts_ms INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'committed'
);

CREATE INDEX IF NOT EXISTS idx_budget_ledger_key_ts ON budget_ledger(ledger_key, ts_ms);
CREATE UNIQUE INDEX IF NOT EXISTS idx_budget_ledger_req ON budget_ledger(ledger_key, request_id) WHERE request_id != '';

CREATE TABLE IF NOT EXISTS revoked_tokens (
  jti TEXT PRIMARY KEY,
  revoked_at_ms INTEGER NOT NULL,
  reason TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS consumed_token_jtis (
  jti TEXT PRIMARY KEY,
  consumed_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS execution_registry (
  execution_key TEXT PRIMARY KEY,
  principal TEXT NOT NULL,
  operation TEXT NOT NULL,
  payload_digest TEXT NOT NULL,
  status TEXT NOT NULL,
  response_json TEXT NOT NULL DEFAULT '',
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS retention_checkpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  purged_through_seq INTEGER NOT NULL,
  last_purged_hash TEXT NOT NULL,
  next_seq INTEGER NOT NULL,
  purged_count INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  sig_hmac TEXT NOT NULL
);
`

// Trace represents a recorded HTTP, MCP, or GraphQL call trace.
type Trace struct {
	Seq            int64  `json:"seq"`
	RunID          string `json:"run_id"`
	TimestampMs    int64  `json:"timestamp_ms"`
	Protocol       string `json:"protocol"`
	Twin           string `json:"twin"`
	Method         string `json:"method"`
	Operation      string `json:"operation"`
	RequestJSON    string `json:"request_json"`
	ResponseJSON   string `json:"response_json"`
	StatusCode     int    `json:"status_code"`
	LatencyMs      int64  `json:"latency_ms"`
	ChaosApplied   string `json:"chaos_applied"`
	PolicyDecision string `json:"policy_decision"`
	PolicyRuleID   string `json:"policy_rule_id"`
	PolicyMessage  string `json:"policy_message"`
	PrevHash       string `json:"prev_hash"`
	EntryHash      string `json:"entry_hash"`
	AgentID        string `json:"agent_id"`
	AgentRole      string `json:"agent_role"`
	DelegatorID    string `json:"delegator_id"`
	DelegatorRole  string `json:"delegator_role"`
	WorkflowID     string `json:"workflow_id"`
}

// RetentionCheckpoint records an authenticated sequence boundary after a trace retention purge (TB-10).
type RetentionCheckpoint struct {
	ID               int64  `json:"id"`
	PurgedThroughSeq int64  `json:"purged_through_seq"`
	LastPurgedHash   string `json:"last_purged_hash"`
	NextSeq          int64  `json:"next_seq"`
	PurgedCount      int64  `json:"purged_count"`
	CreatedAtMs      int64  `json:"created_at_ms"`
	SigHMAC          string `json:"sig_hmac"`
}

// ExecutionClaimResult reports the atomic outcome of ClaimExecution (TB-09).
type ExecutionClaimResult struct {
	Action       string // execute | replay | conflict | in_flight | uncertain
	ResponseJSON string
	Reason       string
}

// TraceChainVerification reports the integrity of the SHA-256 hash-chained trace ledger.
type TraceChainVerification struct {
	Valid       bool                 `json:"valid"`
	Total       int                  `json:"total"`
	TipHash     string               `json:"tipHash"`
	Checkpoint  *RetentionCheckpoint `json:"checkpoint,omitempty"`
	BrokenAtSeq int64                `json:"brokenAtSeq,omitempty"`
	Reason      string               `json:"reason,omitempty"`
}

// RunRecord represents a recorded scenario run.
type RunRecord struct {
	ID           string `json:"id"`
	ScenarioName string `json:"scenario_name"`
	Status       string `json:"status"`
	StartedAt    string `json:"started_at"`
	FinishedAt   string `json:"finished_at,omitempty"`
	SummaryJSON  string `json:"summary_json"`
}

// ModifiedRow represents a changed row in a table diff.
type ModifiedRow struct {
	Before map[string]any `json:"before"`
	After  map[string]any `json:"after"`
}

// TableDiff represents row-level changes for one SQLite table.
type TableDiff struct {
	Added    []map[string]any `json:"added"`
	Modified []ModifiedRow    `json:"modified"`
	Removed  []map[string]any `json:"removed"`
}

// StateDiff represents per-table state diffs against a named snapshot.
type StateDiff struct {
	SandboxID string                `json:"sandboxId"`
	From      string                `json:"from"`
	Tables    map[string]*TableDiff `json:"tables"`
}

// Store manages a sandbox's SQLite database, snapshots, and state inspection.
type Store struct {
	mu        sync.RWMutex
	dataDir   string
	sandboxID string
	db        *sql.DB
}

// Open opens or initializes the SQLite database for a sandbox.
func Open(dataDir, sandboxID string) (*Store, error) {
	if dataDir == "" {
		dataDir = ".twinbox"
	}
	if sandboxID == "" {
		sandboxID = "default"
	}
	s := &Store{
		dataDir:   dataDir,
		sandboxID: sandboxID,
	}
	if err := os.MkdirAll(s.SnapshotsDir(), 0o700); err != nil {
		return nil, fmt.Errorf("create snapshots dir: %w", err)
	}
	if err := os.MkdirAll(s.TwinsDir(), 0o700); err != nil {
		return nil, fmt.Errorf("create twins dir: %w", err)
	}
	if err := s.openDBLocked(); err != nil {
		return nil, err
	}
	_ = os.Chmod(s.DBPath(), 0o600)
	return s, nil
}

func (s *Store) DataDir() string   { return s.dataDir }
func (s *Store) SandboxID() string { return s.sandboxID }

func (s *Store) SandboxDir() string {
	return filepath.Join(s.dataDir, "sandboxes", s.sandboxID)
}

func (s *Store) DBPath() string {
	return filepath.Join(s.SandboxDir(), "state.db")
}

func (s *Store) SnapshotsDir() string {
	return filepath.Join(s.SandboxDir(), "snapshots")
}

func (s *Store) TwinsDir() string {
	return filepath.Join(s.SandboxDir(), "twins")
}

func (s *Store) openDBLocked() error {
	dsn := s.DBPath() + "?_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	execRetry := func(stmt string) error {
		var lastErr error
		for attempt := 0; attempt < 15; attempt++ {
			if _, err := db.Exec(stmt); err == nil {
				return nil
			} else {
				lastErr = err
				lower := strings.ToLower(err.Error())
				if !strings.Contains(lower, "locked") && !strings.Contains(lower, "busy") {
					return err
				}
				time.Sleep(time.Duration(25+attempt*25) * time.Millisecond)
			}
		}
		return lastErr
	}

	pragmas := []string{
		"PRAGMA busy_timeout=5000;",
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
	}
	for _, p := range pragmas {
		if err := execRetry(p); err != nil {
			_ = db.Close()
			return fmt.Errorf("exec pragma %q: %w", p, err)
		}
	}
	if err := execRetry(schemaSQL); err != nil {
		_ = db.Close()
		return fmt.Errorf("init schema: %w", err)
	}
	if err := ensureTraceHashColumns(db); err != nil {
		_ = db.Close()
		return fmt.Errorf("migrate trace hash columns: %w", err)
	}
	s.db = db
	return nil
}

func ensureTraceHashColumns(db *sql.DB) error {
	rows, err := db.Query("PRAGMA table_info(traces)")
	if err != nil {
		return err
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		cols[name] = true
	}
	if !cols["prev_hash"] {
		if _, err := db.Exec("ALTER TABLE traces ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	if !cols["entry_hash"] {
		if _, err := db.Exec("ALTER TABLE traces ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	extraCols := []struct{ name, ddl string }{
		{"agent_id", "ALTER TABLE traces ADD COLUMN agent_id TEXT NOT NULL DEFAULT 'default'"},
		{"agent_role", "ALTER TABLE traces ADD COLUMN agent_role TEXT NOT NULL DEFAULT ''"},
		{"delegator_id", "ALTER TABLE traces ADD COLUMN delegator_id TEXT NOT NULL DEFAULT ''"},
		{"delegator_role", "ALTER TABLE traces ADD COLUMN delegator_role TEXT NOT NULL DEFAULT ''"},
		{"workflow_id", "ALTER TABLE traces ADD COLUMN workflow_id TEXT NOT NULL DEFAULT 'default'"},
	}
	for _, c := range extraCols {
		if !cols[c.name] {
			if _, err := db.Exec(c.ddl); err != nil {
				return err
			}
		}
	}
	return nil
}

// Close closes the active SQLite handle.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil {
		err := s.db.Close()
		s.db = nil
		return err
	}
	return nil
}

// WithDB executes a function holding a read lock on the store's DB handle.
func (s *Store) WithDB(fn func(db *sql.DB) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return fmt.Errorf("store is closed")
	}
	return fn(s.db)
}

// WithTx executes a function inside a write transaction holding the write lock.
func (s *Store) WithTx(fn func(tx *sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return fmt.Errorf("store is closed")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func sanitizeLabel(label string) (string, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		return "", fmt.Errorf("snapshot label cannot be empty")
	}
	if strings.ContainsAny(label, `/\..`) && (strings.Contains(label, "..") || strings.ContainsAny(label, `/\`)) {
		return "", fmt.Errorf("invalid snapshot label %q", label)
	}
	return label, nil
}

// CreateSnapshot checkpoints WAL and atomically copies state.db to snapshots/<label>.db.
func (s *Store) CreateSnapshot(label string) (string, error) {
	clean, err := sanitizeLabel(label)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return "", fmt.Errorf("store is closed")
	}
	if _, err := s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE);"); err != nil {
		return "", fmt.Errorf("wal checkpoint: %w", err)
	}
	if err := os.MkdirAll(s.SnapshotsDir(), 0o755); err != nil {
		return "", err
	}
	dst := filepath.Join(s.SnapshotsDir(), clean+".db")
	tmp := dst + ".tmp"
	if err := copyFile(s.DBPath(), tmp); err != nil {
		return "", fmt.Errorf("copy snapshot: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("rename snapshot: %w", err)
	}
	return dst, nil
}

// RestoreSnapshot closes active DB, removes WAL/SHM sidecars, restores snapshot, and reopens.
func (s *Store) RestoreSnapshot(label string) error {
	clean, err := sanitizeLabel(label)
	if err != nil {
		return err
	}
	src := filepath.Join(s.SnapshotsDir(), clean+".db")
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("snapshot %q not found: %w", clean, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.db != nil {
		_ = s.db.Close()
		s.db = nil
	}
	_ = os.Remove(s.DBPath() + "-wal")
	_ = os.Remove(s.DBPath() + "-shm")

	tmp := s.DBPath() + ".restore.tmp"
	if err := copyFile(src, tmp); err != nil {
		_ = s.openDBLocked()
		return fmt.Errorf("copy snapshot to state.db: %w", err)
	}
	if err := os.Rename(tmp, s.DBPath()); err != nil {
		_ = os.Remove(tmp)
		_ = s.openDBLocked()
		return fmt.Errorf("swap state.db: %w", err)
	}
	return s.openDBLocked()
}

// ListSnapshots returns sorted snapshot labels for this sandbox.
func (s *Store) ListSnapshots() ([]string, error) {
	entries, err := os.ReadDir(s.SnapshotsDir())
	if err != nil {
		if os.IsNotExist(err) {
			return []string{}, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".db") {
			out = append(out, strings.TrimSuffix(e.Name(), ".db"))
		}
	}
	sort.Strings(out)
	return out, nil
}

// ListSandboxes returns sorted sandbox IDs present under <dataDir>/sandboxes.
func (s *Store) ListSandboxes() ([]string, error) {
	root := filepath.Join(s.dataDir, "sandboxes")
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return []string{s.sandboxID}, nil
		}
		return nil, err
	}
	seen := map[string]bool{s.sandboxID: true}
	out := []string{s.sandboxID}
	for _, e := range entries {
		if e.IsDir() && !seen[e.Name()] {
			seen[e.Name()] = true
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// GetState returns all rows of all 11 canonical domain tables.
func (s *Store) GetState() (map[string][]map[string]any, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, fmt.Errorf("store is closed")
	}
	return readAllDomainTables(s.db)
}

// ComputeStateDiff compares current state.db against snapshots/<fromLabel>.db.
func (s *Store) ComputeStateDiff(fromLabel string) (*StateDiff, error) {
	clean, err := sanitizeLabel(fromLabel)
	if err != nil {
		return nil, err
	}
	snapPath := filepath.Join(s.SnapshotsDir(), clean+".db")
	if _, err := os.Stat(snapPath); err != nil {
		return nil, fmt.Errorf("snapshot %q not found: %w", clean, err)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, fmt.Errorf("store is closed")
	}

	currentTables, err := readAllDomainTables(s.db)
	if err != nil {
		return nil, err
	}

	snapDB, err := sql.Open("sqlite", snapPath+"?mode=ro")
	if err != nil {
		return nil, fmt.Errorf("open snapshot db: %w", err)
	}
	defer snapDB.Close()

	snapTables, err := readAllDomainTables(snapDB)
	if err != nil {
		return nil, err
	}

	diff := &StateDiff{
		SandboxID: s.sandboxID,
		From:      clean,
		Tables:    make(map[string]*TableDiff, len(DomainTables)),
	}

	for _, table := range DomainTables {
		beforeRows := indexRowsByPK(table, snapTables[table])
		afterRows := indexRowsByPK(table, currentTables[table])

		td := &TableDiff{
			Added:    []map[string]any{},
			Modified: []ModifiedRow{},
			Removed:  []map[string]any{},
		}

		afterKeys := sortedKeys(afterRows)
		for _, k := range afterKeys {
			afterRow := afterRows[k]
			beforeRow, existed := beforeRows[k]
			if !existed {
				td.Added = append(td.Added, afterRow)
			} else if !rowsEqual(beforeRow, afterRow) {
				td.Modified = append(td.Modified, ModifiedRow{
					Before: beforeRow,
					After:  afterRow,
				})
			}
		}

		beforeKeys := sortedKeys(beforeRows)
		for _, k := range beforeKeys {
			if _, exists := afterRows[k]; !exists {
				td.Removed = append(td.Removed, beforeRows[k])
			}
		}

		diff.Tables[table] = td
	}

	return diff, nil
}

func readAllDomainTables(db *sql.DB) (map[string][]map[string]any, error) {
	out := make(map[string][]map[string]any, len(DomainTables))
	for _, table := range DomainTables {
		rows, err := readTableRows(db, table)
		if err != nil {
			return nil, fmt.Errorf("read table %s: %w", table, err)
		}
		out[table] = rows
	}
	return out, nil
}

func readTableRows(db *sql.DB, table string) ([]map[string]any, error) {
	rows, err := db.Query("SELECT * FROM " + table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}

	result := make([]map[string]any, 0)
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make(map[string]any, len(cols))
		for i, c := range cols {
			v := vals[i]
			if b, ok := v.([]byte); ok {
				row[c] = string(b)
			} else {
				row[c] = v
			}
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

func indexRowsByPK(table string, rows []map[string]any) map[string]map[string]any {
	out := make(map[string]map[string]any, len(rows))
	for _, r := range rows {
		var key string
		if table == "custom_records" {
			key = fmt.Sprintf("%v\x00%v\x00%v", r["twin"], r["entity"], r["id"])
		} else {
			key = fmt.Sprintf("%v", r["id"])
		}
		out[key] = r
	}
	return out
}

func sortedKeys(m map[string]map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func rowsEqual(a, b map[string]any) bool {
	if reflect.DeepEqual(a, b) {
		return true
	}
	aj, err1 := json.Marshal(a)
	bj, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(aj) == string(bj)
}

// ComputeTraceHash computes the canonical SHA-256 hash matching the TypeScript edition bit-for-bit.
func ComputeTraceHash(prevHash string, t Trace) string {
	canonical := strings.Join([]string{
		prevHash,
		t.RunID,
		strconv.FormatInt(t.TimestampMs, 10),
		t.Protocol,
		t.Twin,
		t.Method,
		t.Operation,
		t.RequestJSON,
		t.ResponseJSON,
		strconv.Itoa(t.StatusCode),
		t.PolicyDecision,
		t.PolicyRuleID,
	}, "|")
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// RecordTrace inserts a hash-chained trace entry into SQLite and returns its seq ID.
func (s *Store) RecordTrace(t *Trace) (int64, error) {
	if t.TimestampMs == 0 {
		t.TimestampMs = time.Now().UnixMilli()
	}
	if t.RequestJSON == "" {
		t.RequestJSON = "{}"
	}
	if t.ResponseJSON == "" {
		t.ResponseJSON = "{}"
	}
	if t.PolicyDecision == "" {
		t.PolicyDecision = "allow"
	}
	if t.AgentID == "" {
		t.AgentID = "default"
	}
	if t.WorkflowID == "" {
		t.WorkflowID = "default"
	}
	var seq int64
	err := s.WithTx(func(tx *sql.Tx) error {
		var prevHash string
		err := tx.QueryRow(`SELECT entry_hash FROM traces ORDER BY seq DESC LIMIT 1`).Scan(&prevHash)
		if err == sql.ErrNoRows || prevHash == "" {
			var ckptHash string
			if cerr := tx.QueryRow(`SELECT last_purged_hash FROM retention_checkpoints ORDER BY id DESC LIMIT 1`).Scan(&ckptHash); cerr == nil && ckptHash != "" {
				prevHash = ckptHash
			} else {
				prevHash = "GENESIS"
			}
		} else if err != nil {
			return err
		}
		entryHash := ComputeTraceHash(prevHash, *t)
		t.PrevHash = prevHash
		t.EntryHash = entryHash

		res, err := tx.Exec(`
			INSERT INTO traces (
				run_id, timestamp_ms, protocol, twin, method, operation,
				request_json, response_json, status_code, latency_ms,
				chaos_applied, policy_decision, policy_rule_id, policy_message,
				prev_hash, entry_hash, agent_id, agent_role, delegator_id, delegator_role, workflow_id
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			t.RunID, t.TimestampMs, t.Protocol, t.Twin, t.Method, t.Operation,
			t.RequestJSON, t.ResponseJSON, t.StatusCode, t.LatencyMs,
			t.ChaosApplied, t.PolicyDecision, t.PolicyRuleID, t.PolicyMessage,
			t.PrevHash, t.EntryHash, t.AgentID, t.AgentRole, t.DelegatorID, t.DelegatorRole, t.WorkflowID,
		)
		if err != nil {
			return err
		}
		seq, err = res.LastInsertId()
		return err
	})
	if err != nil {
		return 0, err
	}
	t.Seq = seq
	return seq, nil
}

// ComputeCheckpointSig computes the HMAC-SHA256 (or SHA-256) authentication tag for a retention checkpoint.
func ComputeCheckpointSig(c RetentionCheckpoint, secret string) string {
	body := fmt.Sprintf("%d|%s|%d|%d|%d", c.PurgedThroughSeq, c.LastPurgedHash, c.NextSeq, c.PurgedCount, c.CreatedAtMs)
	if strings.TrimSpace(secret) != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte(body))
		return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
	}
	sum := sha256.Sum256([]byte(body))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// VerifyTraceChain validates the SHA-256 hash chain across all retained traces and checkpoints.
func (s *Store) VerifyTraceChain(checkpointSecret ...string) (TraceChainVerification, error) {
	secret := ""
	if len(checkpointSecret) > 0 {
		secret = checkpointSecret[0]
	}

	var checkpoints []RetentionCheckpoint
	err := s.WithDB(func(db *sql.DB) error {
		rows, err := db.Query(`SELECT id, purged_through_seq, last_purged_hash, next_seq, purged_count, created_at_ms, sig_hmac FROM retention_checkpoints ORDER BY id ASC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c RetentionCheckpoint
			if err := rows.Scan(&c.ID, &c.PurgedThroughSeq, &c.LastPurgedHash, &c.NextSeq, &c.PurgedCount, &c.CreatedAtMs, &c.SigHMAC); err != nil {
				return err
			}
			checkpoints = append(checkpoints, c)
		}
		return rows.Err()
	})
	if err != nil {
		return TraceChainVerification{}, err
	}

	var latestCkpt *RetentionCheckpoint
	for i := range checkpoints {
		c := checkpoints[i]
		if secret != "" && !strings.HasPrefix(c.SigHMAC, "hmac-sha256:") {
			cp := c
			return TraceChainVerification{
				Valid:      false,
				TipHash:    "GENESIS",
				Checkpoint: &cp,
				Reason:     fmt.Sprintf("Retention checkpoint #%d lacks a trusted HMAC signature", c.ID),
			}, nil
		}
		if secret != "" || strings.HasPrefix(c.SigHMAC, "sha256:") {
			expected := ComputeCheckpointSig(c, secret)
			if subtle.ConstantTimeCompare([]byte(c.SigHMAC), []byte(expected)) != 1 {
				cp := c
				return TraceChainVerification{
					Valid:      false,
					TipHash:    "GENESIS",
					Checkpoint: &cp,
					Reason:     fmt.Sprintf("Retention checkpoint #%d signature verification failed (tamper detected)", c.ID),
				}, nil
			}
		}
		cp := c
		latestCkpt = &cp
	}

	traces, err := s.ListTraces(100000, "")
	if err != nil {
		return TraceChainVerification{}, err
	}
	expectedPrev := "GENESIS"
	if latestCkpt != nil {
		expectedPrev = latestCkpt.LastPurgedHash
	}
	tipHash := expectedPrev

	if latestCkpt != nil && len(traces) > 0 && traces[0].Seq <= latestCkpt.PurgedThroughSeq {
		return TraceChainVerification{
			Valid:       false,
			Total:       len(traces),
			TipHash:     tipHash,
			Checkpoint:  latestCkpt,
			BrokenAtSeq: traces[0].Seq,
			Reason:      fmt.Sprintf("Retained trace #%d violates checkpoint sequence boundary (%d)", traces[0].Seq, latestCkpt.PurgedThroughSeq),
		}, nil
	}

	for _, row := range traces {
		if row.EntryHash == "" {
			return TraceChainVerification{
				Valid:       false,
				Total:       len(traces),
				TipHash:     tipHash,
				Checkpoint:  latestCkpt,
				BrokenAtSeq: row.Seq,
				Reason:      fmt.Sprintf("Trace #%d is missing entry_hash", row.Seq),
			}, nil
		}
		if row.PrevHash != expectedPrev {
			return TraceChainVerification{
				Valid:       false,
				Total:       len(traces),
				TipHash:     tipHash,
				Checkpoint:  latestCkpt,
				BrokenAtSeq: row.Seq,
				Reason:      fmt.Sprintf("Trace #%d prev_hash mismatch", row.Seq),
			}, nil
		}
		recomputed := ComputeTraceHash(expectedPrev, row)
		if recomputed != row.EntryHash {
			return TraceChainVerification{
				Valid:       false,
				Total:       len(traces),
				TipHash:     tipHash,
				Checkpoint:  latestCkpt,
				BrokenAtSeq: row.Seq,
				Reason:      fmt.Sprintf("Trace #%d content tampered (hash mismatch)", row.Seq),
			}, nil
		}
		expectedPrev = row.EntryHash
		tipHash = row.EntryHash
	}
	return TraceChainVerification{
		Valid:      true,
		Total:      len(traces),
		TipHash:    tipHash,
		Checkpoint: latestCkpt,
	}, nil
}

// ListTraces returns recorded traces ordered by seq ascending (or latest N).
func (s *Store) ListTraces(limit int, runID string) ([]Trace, error) {
	if limit <= 0 {
		limit = 500
	}
	out := make([]Trace, 0)
	err := s.WithDB(func(db *sql.DB) error {
		var rows *sql.Rows
		var err error
		if runID != "" {
			rows, err = db.Query(`
				SELECT seq, run_id, timestamp_ms, protocol, twin, method, operation,
				       request_json, response_json, status_code, latency_ms,
				       chaos_applied, policy_decision, policy_rule_id, policy_message,
				       prev_hash, entry_hash, agent_id, agent_role, delegator_id, delegator_role, workflow_id
				FROM traces WHERE run_id = ? ORDER BY seq ASC LIMIT ?`, runID, limit)
		} else {
			rows, err = db.Query(`
				SELECT seq, run_id, timestamp_ms, protocol, twin, method, operation,
				       request_json, response_json, status_code, latency_ms,
				       chaos_applied, policy_decision, policy_rule_id, policy_message,
				       prev_hash, entry_hash, agent_id, agent_role, delegator_id, delegator_role, workflow_id
				FROM traces ORDER BY seq ASC LIMIT ?`, limit)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t Trace
			if err := rows.Scan(
				&t.Seq, &t.RunID, &t.TimestampMs, &t.Protocol, &t.Twin, &t.Method, &t.Operation,
				&t.RequestJSON, &t.ResponseJSON, &t.StatusCode, &t.LatencyMs,
				&t.ChaosApplied, &t.PolicyDecision, &t.PolicyRuleID, &t.PolicyMessage,
				&t.PrevHash, &t.EntryHash, &t.AgentID, &t.AgentRole, &t.DelegatorID, &t.DelegatorRole, &t.WorkflowID,
			); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// ClearTraces deletes all traces in the active sandbox.
func (s *Store) ClearTraces() error {
	return s.WithDB(func(db *sql.DB) error {
		_, err := db.Exec("DELETE FROM traces")
		return err
	})
}

// UpsertRun inserts or updates a scenario run record.
func (s *Store) UpsertRun(r RunRecord) error {
	if r.SummaryJSON == "" {
		r.SummaryJSON = "{}"
	}
	return s.WithDB(func(db *sql.DB) error {
		var finished sql.NullString
		if r.FinishedAt != "" {
			finished = sql.NullString{String: r.FinishedAt, Valid: true}
		}
		_, err := db.Exec(`
			INSERT INTO runs (id, scenario_name, status, started_at, finished_at, summary_json)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				scenario_name = excluded.scenario_name,
				status = excluded.status,
				finished_at = excluded.finished_at,
				summary_json = excluded.summary_json`,
			r.ID, r.ScenarioName, r.Status, r.StartedAt, finished, r.SummaryJSON,
		)
		return err
	})
}

// ListRuns returns recorded runs ordered newest first.
func (s *Store) ListRuns(limit int) ([]RunRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	out := make([]RunRecord, 0)
	err := s.WithDB(func(db *sql.DB) error {
		rows, err := db.Query(`
			SELECT id, scenario_name, status, started_at, COALESCE(finished_at, ''), summary_json
			FROM runs ORDER BY started_at DESC LIMIT ?`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r RunRecord
			if err := rows.Scan(&r.ID, &r.ScenarioName, &r.Status, &r.StartedAt, &r.FinishedAt, &r.SummaryJSON); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// GetRun returns a single run by ID.
func (s *Store) GetRun(id string) (*RunRecord, error) {
	var r RunRecord
	err := s.WithDB(func(db *sql.DB) error {
		return db.QueryRow(`
			SELECT id, scenario_name, status, started_at, COALESCE(finished_at, ''), summary_json
			FROM runs WHERE id = ?`, id).Scan(
			&r.ID, &r.ScenarioName, &r.Status, &r.StartedAt, &r.FinishedAt, &r.SummaryJSON,
		)
	})
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// ClearDomainTables wipes all domain tables before fresh seeding.
func (s *Store) ClearDomainTables() error {
	return s.WithTx(func(tx *sql.Tx) error {
		for _, table := range DomainTables {
			if _, err := tx.Exec("DELETE FROM " + table); err != nil {
				return err
			}
		}
		return nil
	})
}

// BudgetCheckItem describes one cumulative budget check to perform atomically.
type BudgetCheckItem struct {
	RuleID        string
	LedgerKey     string
	Delta         float64
	MaxTotal      float64
	WindowSeconds float64
}

// BudgetExceededInfo reports which budget rule exceeded its limit.
type BudgetExceededInfo struct {
	RuleID        string
	LedgerKey     string
	Used          float64
	Projected     float64
	MaxTotal      float64
	Remaining     float64
	WindowSeconds float64
}

// BudgetReserveResult reports the outcome of an atomic durable budget reservation.
type BudgetReserveResult struct {
	Allowed      bool
	Deduplicated bool
	Exceeded     *BudgetExceededInfo
}

// GetBudgetUsage returns cumulative active spend for ledgerKey within windowSeconds.
func (s *Store) GetBudgetUsage(ledgerKey string, windowSeconds float64, nowMs int64) (float64, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return 0, 0, fmt.Errorf("storage database is closed")
	}
	var used float64
	var cnt int
	var err error
	if windowSeconds > 0 {
		cutoff := nowMs - int64(windowSeconds*1000)
		err = s.db.QueryRow(
			"SELECT COALESCE(SUM(amount), 0), COUNT(*) FROM budget_ledger WHERE ledger_key = ? AND status IN ('reserved', 'committed', 'uncertain') AND ts_ms >= ?",
			ledgerKey, cutoff,
		).Scan(&used, &cnt)
	} else {
		err = s.db.QueryRow(
			"SELECT COALESCE(SUM(amount), 0), COUNT(*) FROM budget_ledger WHERE ledger_key = ? AND status IN ('reserved', 'committed', 'uncertain')",
			ledgerKey,
		).Scan(&used, &cnt)
	}
	return used, cnt, err
}

// TryReserveBudgets atomically checks and records spend across processes using SQLite BEGIN IMMEDIATE.
func (s *Store) TryReserveBudgets(items []BudgetCheckItem, nowMs int64, requestID string, dryRun bool) (BudgetReserveResult, error) {
	if len(items) == 0 {
		return BudgetReserveResult{Allowed: true}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return BudgetReserveResult{Allowed: false}, fmt.Errorf("storage database is closed")
	}

	if _, err := s.db.Exec("BEGIN IMMEDIATE;"); err != nil {
		return BudgetReserveResult{Allowed: false}, fmt.Errorf("begin immediate budget tx: %w", err)
	}
	rolledBack := false
	rollback := func() {
		if !rolledBack {
			_, _ = s.db.Exec("ROLLBACK;")
			rolledBack = true
		}
	}

	cleanReqID := strings.TrimSpace(requestID)
	if cleanReqID != "" {
		allDedup := true
		for _, item := range items {
			var existingID int64
			err := s.db.QueryRow(
				"SELECT id FROM budget_ledger WHERE ledger_key = ? AND request_id = ? AND status IN ('reserved', 'committed', 'uncertain') LIMIT 1",
				item.LedgerKey, cleanReqID,
			).Scan(&existingID)
			if err == sql.ErrNoRows {
				allDedup = false
				break
			}
			if err != nil {
				rollback()
				return BudgetReserveResult{Allowed: false}, err
			}
		}
		if allDedup {
			if _, err := s.db.Exec("COMMIT;"); err != nil {
				rollback()
				return BudgetReserveResult{Allowed: false}, err
			}
			return BudgetReserveResult{Allowed: true, Deduplicated: true}, nil
		}
	}

	for _, item := range items {
		var used float64
		var err error
		if item.WindowSeconds > 0 {
			cutoff := nowMs - int64(item.WindowSeconds*1000)
			err = s.db.QueryRow(
				"SELECT COALESCE(SUM(amount), 0) FROM budget_ledger WHERE ledger_key = ? AND status IN ('reserved', 'committed', 'uncertain') AND ts_ms >= ?",
				item.LedgerKey, cutoff,
			).Scan(&used)
		} else {
			err = s.db.QueryRow(
				"SELECT COALESCE(SUM(amount), 0) FROM budget_ledger WHERE ledger_key = ? AND status IN ('reserved', 'committed', 'uncertain')",
				item.LedgerKey,
			).Scan(&used)
		}
		if err != nil {
			rollback()
			return BudgetReserveResult{Allowed: false}, err
		}
		projected := used + item.Delta
		if projected > item.MaxTotal {
			rollback()
			rem := item.MaxTotal - used
			if rem < 0 {
				rem = 0
			}
			return BudgetReserveResult{
				Allowed: false,
				Exceeded: &BudgetExceededInfo{
					RuleID:        item.RuleID,
					LedgerKey:     item.LedgerKey,
					Used:          used,
					Projected:     projected,
					MaxTotal:      item.MaxTotal,
					Remaining:     rem,
					WindowSeconds: item.WindowSeconds,
				},
			}, nil
		}
	}

	if !dryRun {
		for _, item := range items {
			if _, err := s.db.Exec(
				"INSERT INTO budget_ledger (ledger_key, request_id, amount, ts_ms, status) VALUES (?, ?, ?, ?, 'committed')",
				item.LedgerKey, cleanReqID, item.Delta, nowMs,
			); err != nil {
				rollback()
				return BudgetReserveResult{Allowed: false}, err
			}
		}
	}

	if _, err := s.db.Exec("COMMIT;"); err != nil {
		rollback()
		return BudgetReserveResult{Allowed: false}, err
	}
	return BudgetReserveResult{Allowed: true}, nil
}

// RollbackBudgetRequest marks any active budget entries for requestID as rolled_back.
func (s *Store) RollbackBudgetRequest(requestID string) (int64, error) {
	clean := strings.TrimSpace(requestID)
	if clean == "" {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return 0, fmt.Errorf("storage database is closed")
	}
	res, err := s.db.Exec(
		"UPDATE budget_ledger SET status = 'rolled_back' WHERE request_id = ? AND status IN ('reserved', 'committed', 'uncertain')",
		clean,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// MarkBudgetUncertain marks active budget entries for requestID as uncertain (still held against caps).
func (s *Store) MarkBudgetUncertain(requestID string) (int64, error) {
	clean := strings.TrimSpace(requestID)
	if clean == "" {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return 0, fmt.Errorf("storage database is closed")
	}
	res, err := s.db.Exec(
		"UPDATE budget_ledger SET status = 'uncertain' WHERE request_id = ? AND status IN ('reserved', 'committed')",
		clean,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ResetBudgets clears all rows from budget_ledger.
func (s *Store) ResetBudgets() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return fmt.Errorf("storage database is closed")
	}
	_, err := s.db.Exec("DELETE FROM budget_ledger;")
	return err
}

// RevokeToken persists a revoked token jti in SQLite (TB-05).
func (s *Store) RevokeToken(jti, reason string) error {
	clean := strings.TrimSpace(jti)
	if clean == "" {
		return nil
	}
	if reason == "" {
		reason = "revoked"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return fmt.Errorf("storage database is closed")
	}
	_, err := s.db.Exec(
		"INSERT OR REPLACE INTO revoked_tokens (jti, revoked_at_ms, reason) VALUES (?, ?, ?)",
		clean, time.Now().UnixMilli(), reason,
	)
	return err
}

// IsTokenRevoked checks whether jti exists in revoked_tokens (TB-05).
func (s *Store) IsTokenRevoked(jti string) bool {
	clean := strings.TrimSpace(jti)
	if clean == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return false
	}
	var found string
	err := s.db.QueryRow("SELECT jti FROM revoked_tokens WHERE jti = ? LIMIT 1", clean).Scan(&found)
	return err == nil && found != ""
}

// TryConsumeTokenJti atomically consumes a single-use token jti across instances (TB-14).
func (s *Store) TryConsumeTokenJti(jti string, expiresAtMs, nowMs int64) (bool, error) {
	clean := strings.TrimSpace(jti)
	if clean == "" {
		return false, nil
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return false, fmt.Errorf("storage database is closed")
	}
	if _, err := s.db.Exec("BEGIN IMMEDIATE;"); err != nil {
		return false, err
	}
	_, _ = s.db.Exec("DELETE FROM consumed_token_jtis WHERE expires_at_ms <= ?", nowMs)
	var existing string
	err := s.db.QueryRow("SELECT jti FROM consumed_token_jtis WHERE jti = ? LIMIT 1", clean).Scan(&existing)
	if err == nil {
		_, _ = s.db.Exec("ROLLBACK;")
		return false, nil
	}
	if err != sql.ErrNoRows {
		_, _ = s.db.Exec("ROLLBACK;")
		return false, err
	}
	if _, err := s.db.Exec("INSERT INTO consumed_token_jtis (jti, consumed_at_ms, expires_at_ms) VALUES (?, ?, ?)", clean, nowMs, expiresAtMs); err != nil {
		_, _ = s.db.Exec("ROLLBACK;")
		return false, err
	}
	if _, err := s.db.Exec("COMMIT;"); err != nil {
		_, _ = s.db.Exec("ROLLBACK;")
		return false, err
	}
	return true, nil
}

// ClaimExecution atomically claims an execution key or replays/rejects duplicates (TB-09).
func (s *Store) ClaimExecution(executionKey, principal, operation, payloadDigest string, nowMs int64) (ExecutionClaimResult, error) {
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ExecutionClaimResult{}, fmt.Errorf("storage database is closed")
	}
	if _, err := s.db.Exec("BEGIN IMMEDIATE;"); err != nil {
		return ExecutionClaimResult{}, err
	}
	var exPrincipal, exOp, exDigest, exStatus, exResp string
	err := s.db.QueryRow(
		"SELECT principal, operation, payload_digest, status, response_json FROM execution_registry WHERE execution_key = ? LIMIT 1",
		executionKey,
	).Scan(&exPrincipal, &exOp, &exDigest, &exStatus, &exResp)

	if err == sql.ErrNoRows {
		if _, ierr := s.db.Exec(
			"INSERT INTO execution_registry (execution_key, principal, operation, payload_digest, status, response_json, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, 'in_flight', '', ?, ?)",
			executionKey, principal, operation, payloadDigest, nowMs, nowMs,
		); ierr != nil {
			_, _ = s.db.Exec("ROLLBACK;")
			return ExecutionClaimResult{}, ierr
		}
		if _, cerr := s.db.Exec("COMMIT;"); cerr != nil {
			_, _ = s.db.Exec("ROLLBACK;")
			return ExecutionClaimResult{}, cerr
		}
		return ExecutionClaimResult{Action: "execute"}, nil
	}
	if err != nil {
		_, _ = s.db.Exec("ROLLBACK;")
		return ExecutionClaimResult{}, err
	}

	if exPrincipal != principal || exOp != operation || exDigest != payloadDigest {
		_, _ = s.db.Exec("ROLLBACK;")
		return ExecutionClaimResult{Action: "conflict", Reason: "Idempotency key reused with conflicting principal, operation, or payload digest"}, nil
	}
	switch exStatus {
	case "completed":
		_, _ = s.db.Exec("COMMIT;")
		return ExecutionClaimResult{Action: "replay", ResponseJSON: exResp}, nil
	case "in_flight":
		_, _ = s.db.Exec("ROLLBACK;")
		return ExecutionClaimResult{Action: "in_flight", Reason: "Duplicate request rejected while identical execution is already in flight"}, nil
	case "uncertain":
		_, _ = s.db.Exec("ROLLBACK;")
		return ExecutionClaimResult{Action: "uncertain", Reason: "Previous execution outcome is uncertain; reconcile before retrying"}, nil
	default:
		// Confirmed failed execution -> reclaim atomically for retry
		if _, uerr := s.db.Exec("UPDATE execution_registry SET status = 'in_flight', updated_at_ms = ? WHERE execution_key = ?", nowMs, executionKey); uerr != nil {
			_, _ = s.db.Exec("ROLLBACK;")
			return ExecutionClaimResult{}, uerr
		}
		if _, cerr := s.db.Exec("COMMIT;"); cerr != nil {
			_, _ = s.db.Exec("ROLLBACK;")
			return ExecutionClaimResult{}, cerr
		}
		return ExecutionClaimResult{Action: "execute"}, nil
	}
}

// CompleteExecution persists the final execution status and response JSON (TB-09).
func (s *Store) CompleteExecution(executionKey, status, responseJSON string, nowMs int64) error {
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return fmt.Errorf("storage database is closed")
	}
	_, err := s.db.Exec(
		"UPDATE execution_registry SET status = ?, response_json = ?, updated_at_ms = ? WHERE execution_key = ?",
		status, responseJSON, nowMs, executionKey,
	)
	return err
}

// ReconcileExecution allows an operator to mark an uncertain execution as completed or failed (TB-09).
func (s *Store) ReconcileExecution(executionKey, status, responseJSON string, nowMs int64) (bool, error) {
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return false, fmt.Errorf("storage database is closed")
	}
	res, err := s.db.Exec(
		"UPDATE execution_registry SET status = ?, response_json = ?, updated_at_ms = ? WHERE execution_key = ?",
		status, responseJSON, nowMs, executionKey,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// PurgeExpiredTraces atomically purges contiguous expired traces and writes an authenticated retention checkpoint (TB-07 & TB-10).
func (s *Store) PurgeExpiredTraces(retentionDays float64, nowMs int64, checkpointSecret ...string) (int64, int64, error) {
	rem, kept, _, err := s.PurgeExpiredTracesWithCheckpoint(retentionDays, nowMs, checkpointSecret...)
	return rem, kept, err
}

// PurgeExpiredTracesWithCheckpoint returns removed, kept, and the created RetentionCheckpoint (if any).
func (s *Store) PurgeExpiredTracesWithCheckpoint(retentionDays float64, nowMs int64, checkpointSecret ...string) (int64, int64, *RetentionCheckpoint, error) {
	if retentionDays < 0 {
		retentionDays = 7
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	secret := ""
	if len(checkpointSecret) > 0 {
		secret = checkpointSecret[0]
	}
	cutoff := nowMs - int64(retentionDays*86400000)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return 0, 0, nil, fmt.Errorf("storage database is closed")
	}
	if _, err := s.db.Exec("BEGIN IMMEDIATE;"); err != nil {
		return 0, 0, nil, err
	}
	rollback := func() { _, _ = s.db.Exec("ROLLBACK;") }

	var firstKeptSeq int64
	hasKept := s.db.QueryRow("SELECT seq FROM traces WHERE timestamp_ms >= ? ORDER BY seq ASC LIMIT 1", cutoff).Scan(&firstKeptSeq) == nil

	var lastSeq int64
	var lastHash string
	var removed int64
	hasExpired := false

	if hasKept {
		if err := s.db.QueryRow("SELECT seq, entry_hash FROM traces WHERE seq < ? ORDER BY seq DESC LIMIT 1", firstKeptSeq).Scan(&lastSeq, &lastHash); err == nil {
			hasExpired = true
			res, derr := s.db.Exec("DELETE FROM traces WHERE seq <= ?", lastSeq)
			if derr != nil {
				rollback()
				return 0, 0, nil, derr
			}
			removed, _ = res.RowsAffected()
		}
	} else {
		if err := s.db.QueryRow("SELECT seq, entry_hash FROM traces ORDER BY seq DESC LIMIT 1").Scan(&lastSeq, &lastHash); err == nil {
			hasExpired = true
			res, derr := s.db.Exec("DELETE FROM traces")
			if derr != nil {
				rollback()
				return 0, 0, nil, derr
			}
			removed, _ = res.RowsAffected()
		}
	}

	var ckpt *RetentionCheckpoint
	if hasExpired && removed > 0 {
		nextSeq := int64(0)
		if hasKept {
			nextSeq = firstKeptSeq
		}
		c := RetentionCheckpoint{
			PurgedThroughSeq: lastSeq,
			LastPurgedHash:   lastHash,
			NextSeq:          nextSeq,
			PurgedCount:      removed,
			CreatedAtMs:      nowMs,
		}
		c.SigHMAC = ComputeCheckpointSig(c, secret)
		ins, ierr := s.db.Exec(
			"INSERT INTO retention_checkpoints (purged_through_seq, last_purged_hash, next_seq, purged_count, created_at_ms, sig_hmac) VALUES (?, ?, ?, ?, ?, ?)",
			c.PurgedThroughSeq, c.LastPurgedHash, c.NextSeq, c.PurgedCount, c.CreatedAtMs, c.SigHMAC,
		)
		if ierr != nil {
			rollback()
			return 0, 0, nil, ierr
		}
		c.ID, _ = ins.LastInsertId()
		ckpt = &c
	}

	var kept int64
	_ = s.db.QueryRow("SELECT COUNT(*) FROM traces").Scan(&kept)
	if _, cerr := s.db.Exec("COMMIT;"); cerr != nil {
		rollback()
		return 0, 0, nil, cerr
	}
	return removed, kept, ckpt, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
