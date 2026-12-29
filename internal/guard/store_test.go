package guard

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func storeOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func storeConfig(t *testing.T) Config {
	t.Helper()
	root := filepath.Join(t.TempDir(), "guard ?#")
	for _, dir := range []string{"", "data", "keys"} {
		storeOK(t, os.Mkdir(filepath.Join(root, dir), 0700))
	}
	for _, name := range []string{"index.key", "audit.key"} {
		key := make([]byte, keyBytes)
		_, err := rand.Read(key)
		storeOK(t, err)
		storeOK(t, os.WriteFile(filepath.Join(root, "keys", name), key, 0600))
	}
	storeOK(t, os.WriteFile(filepath.Join(root, "data", "initialize"), nil, 0600))
	return Config{Root: root, Active: true, Audit: true}
}

func openTestStore(t *testing.T, cfg Config) *Store {
	t.Helper()
	s, err := Open(cfg)
	storeOK(t, err)
	t.Cleanup(func() { storeOK(t, s.Close()) })
	return s
}

func storeExec(t *testing.T, s *Store, query string) {
	t.Helper()
	_, err := s.db.Exec(query)
	storeOK(t, err)
}

func storeCount(t *testing.T, s *Store, query string, want int) {
	t.Helper()
	var got int
	storeOK(t, s.db.QueryRow(query).Scan(&got))
	if got != want {
		t.Fatalf("%q = %d, want %d", query, got, want)
	}
}

func storeTurn(id, version int) *Turn {
	return &Turn{
		ID: fmt.Sprintf("request-%d", id), Endpoint: "/v1/responses",
		Key:     Key{Session: "private-business-session", Model: "model-1", System: sha256.Sum256([]byte("system"))},
		Request: json.RawMessage(fmt.Sprintf(`{"input":"private-content-%d"}`, version)),
	}
}

var storeFailure = Failure{Code: "bio_policy", Source: "lifecycle", Detail: json.RawMessage(`{"detail":"private-detail"}`)}

func checkStorePrivacy(t *testing.T, cfg Config) {
	t.Helper()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		path := filepath.Join(cfg.Root, "data", "session-guard.db"+suffix)
		info, err := os.Stat(path)
		storeOK(t, err)
		if info.Mode() != 0600 {
			t.Fatalf("%s permissions: %v", path, info.Mode())
		}
		data, err := os.ReadFile(path)
		storeOK(t, err)
		if bytes.Contains(data, []byte("private-")) {
			t.Fatalf("plaintext in %s", path)
		}
	}
}

func TestRecord(t *testing.T) {
	cfg := storeConfig(t)
	s := openTestStore(t, cfg)
	storeCount(t, s, "PRAGMA foreign_keys", 1)
	storeCount(t, s, "PRAGMA synchronous", 2)
	storeCount(t, s, "PRAGMA busy_timeout", 5000)
	if _, err := os.Stat(filepath.Join(cfg.Root, "data", "initialize")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("permit not consumed: %v", err)
	}
	a := storeTurn(1, 1)
	a.Output = json.RawMessage(`["private-output"]`)
	if _, hit, err := s.Hit(a); hit || err != nil {
		t.Fatalf("miss: %v %v", hit, err)
	}
	storeCount(t, s, "SELECT count(*) FROM audit_events", 0)
	storeOK(t, s.Observe(a, storeFailure))
	storeOK(t, s.Observe(a, storeFailure))
	b := storeTurn(2, 2)
	b.Missing = []string{"attachment"}
	for _, next := range []*Turn{b, b, storeTurn(3, 1)} {
		settings, hit, err := s.Hit(next)
		storeOK(t, err)
		if !hit || settings != (Settings{Mode: "warning", Warning: defaultWarning, MaxSnapshots: 1000, Revision: 1}) {
			t.Fatal("missing hit or wrong defaults")
		}
	}
	storeCount(t, s, "SELECT count(*) FROM context_versions", 2)
	storeCount(t, s, "SELECT count(*) FROM audit_snapshots", 2)
	storeCount(t, s, "SELECT count(*) FROM flagged_sessions WHERE observation_count=1 AND hit_count=2", 1)
	page, err := s.List(Filter{Session: a.Key.Session})
	storeOK(t, err)
	if len(page.Events) != 3 {
		t.Fatalf("A/B/A: %d events", len(page.Events))
	}
	for i, e := range page.Events {
		if e.Changed != (i == 1) || e.Incomplete != (i == 1) || e.State != "available" {
			t.Fatalf("invalid event metadata %d", i)
		}
	}
	if page.Events[0].VersionID != page.Events[2].VersionID || page.Events[0].VersionID == page.Events[1].VersionID {
		t.Fatal("expected A/B/A version sequence")
	}
	metadata, err := json.Marshal(page)
	storeOK(t, err)
	if bytes.Contains(metadata, []byte("private-")) {
		t.Fatal("list leaked plaintext")
	}
	for i, want := range []*Turn{a, b} {
		wantLocal := want == b
		plain, err := s.View(page.Events[i].VersionID)
		storeOK(t, err)
		var snap snapshot
		storeOK(t, json.Unmarshal(plain, &snap))
		if snap.LocalNotSent != wantLocal || (snap.Failure == nil) != wantLocal || snap.CompleteForReceived == wantLocal {
			t.Fatal("wrong snapshot manifest")
		}
		if snap.CaptureMode != "original" || snap.BusinessSessionID != want.Key.Session {
			t.Fatal("missing original mode or business session")
		}
		if snap.RequestID != want.ID || !bytes.Equal(snap.Request, want.Request) {
			t.Fatal("wrong first request for version")
		}
		if !wantLocal && (!bytes.Equal(snap.Output, a.Output) || !bytes.Equal(snap.Failure.Detail, storeFailure.Detail)) {
			t.Fatal("first output or failure was overwritten")
		}
	}
	checkStorePrivacy(t, cfg)
	storeOK(t, s.Close())
	cfg.Audit = false
	s = openTestStore(t, cfg)
	if _, err := s.View(page.Events[0].VersionID); err != nil {
		t.Fatalf("history after audit stopped: %v", err)
	}
	storeCount(t, s, "SELECT count(*) FROM audit_events", 3)
	if _, hit, err := s.Hit(storeTurn(4, 3)); err != nil || !hit {
		t.Fatalf("hit after audit stopped: %v %v", hit, err)
	}
	storeCount(t, s, "SELECT count(*) FROM audit_snapshots", 2)

	t.Run("legacy ciphertext and identical original request", func(t *testing.T) {
		cfg := storeConfig(t)
		s := openTestStore(t, cfg)
		storeOK(t, s.Observe(a, storeFailure))

		// Pin the pre-original wire format, AAD and digest domain independently of seal.
		legacy := []byte(`{"request_id":"request-1","endpoint":"/v1/responses","stream":false,` +
			`"request":{"input":"private-content-1"},"complete_for_received":true,"truncated":false,` +
			`"missing_fields":[],"external_refs":[],"redactions":[],"output":["private-output"],` +
			`"failure":{"code":"bio_policy","source":"lifecycle","status":0,"detail":{"field":"error.code"}},"local_not_sent":false}`)
		sealed := s.aead.Seal(nil, nil, legacy, []byte("snapshot:1:"+s.keyID+":1:request-1"))
		_, err := s.db.Exec("UPDATE audit_snapshots SET format=1, nonce=?, ciphertext=?", sealed[:nonceBytes], sealed[nonceBytes:])
		storeOK(t, err)
		_, err = s.db.Exec("UPDATE context_versions SET context_hash=?", s.digest("context", a.Request))
		storeOK(t, err)
		storeExec(t, s, `INSERT INTO audit_events(at,flag_id,version_id,target_version_id,request_id,
			event_type,action,reason,source,actor) VALUES (1,1,1,1,'legacy-view',
			'management','view_snapshot','success','management','viewer')`)
		storeOK(t, s.Close())

		s = openTestStore(t, cfg)
		storeOK(t, s.Observe(storeTurn(2, 1), storeFailure))
		storeCount(t, s, "SELECT count(*) FROM flagged_sessions", 1)
		storeCount(t, s, "SELECT count(*) FROM audit_snapshots", 2)
		old, err := s.View(1)
		storeOK(t, err)
		if !bytes.Equal(old, legacy) {
			t.Fatal("legacy snapshot was rewritten")
		}
		var nonce, ciphertext []byte
		storeOK(t, s.db.QueryRow(`SELECT nonce,ciphertext FROM audit_snapshots WHERE version_id=1`).Scan(&nonce, &ciphertext))
		if !bytes.Equal(nonce, sealed[:nonceBytes]) || !bytes.Equal(ciphertext, sealed[nonceBytes:]) {
			t.Fatal("legacy ciphertext was rewritten")
		}
		plain, err := s.View(2)
		storeOK(t, err)
		var current snapshot
		storeOK(t, json.Unmarshal(plain, &current))
		if current.CaptureMode != "original" || current.RequestID != "request-2" {
			t.Fatal("new request reused legacy snapshot")
		}
		storeCount(t, s, "SELECT count(*) FROM audit_events", 3)
		storeCount(t, s, `SELECT count(*) FROM audit_events WHERE request_id='legacy-view' AND actor='viewer'
			AND action='view_snapshot' AND result='success' AND flag_id=1 AND version_id=1 AND target_version_id=1`, 1)
		checkStorePrivacy(t, cfg)
	})

	t.Run("concurrent observations", func(t *testing.T) {
		s := openTestStore(t, storeConfig(t))
		const n = 24
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				if err := s.Observe(storeTurn(i, 1), storeFailure); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		storeCount(t, s, "SELECT observation_count FROM flagged_sessions", n)
		storeCount(t, s, "SELECT count(*) FROM audit_events WHERE event_type='flag'", 1)
		storeCount(t, s, "SELECT count(*) FROM audit_events WHERE event_type='repeat'", n-1)
		storeCount(t, s, "SELECT count(*) FROM audit_snapshots", 1)
	})

	t.Run("audit disabled", func(t *testing.T) {
		cfg := storeConfig(t)
		cfg.Audit = false
		s := openTestStore(t, cfg)
		storeOK(t, s.Observe(a, storeFailure))
		if _, hit, err := s.Hit(b); !hit || err != nil {
			t.Fatalf("metadata-only hit: %v %v", hit, err)
		}
		storeCount(t, s, "SELECT count(*) FROM context_versions", 0)
		storeCount(t, s, "SELECT count(*) FROM audit_snapshots", 0)
		storeCount(t, s, "SELECT count(*) FROM audit_events WHERE version_id IS NULL", 2)
		checkStorePrivacy(t, cfg)
	})
}

func TestFIFO(t *testing.T) {
	cfg := storeConfig(t)
	s := openTestStore(t, cfg)
	storeOK(t, s.Observe(storeTurn(1, 1), storeFailure))
	for i := 2; i <= 1001; i++ {
		if i == 1001 {
			storeExec(t, s, "UPDATE audit_snapshots SET created_at=1")
		}
		if _, hit, err := s.Hit(storeTurn(i, i)); !hit || err != nil {
			t.Fatalf("hit %d: %v %v", i, hit, err)
		}
	}
	storeCount(t, s, "SELECT count(*) FROM audit_snapshots", 1000)
	storeCount(t, s, "SELECT min(id) FROM audit_snapshots", 2)
	storeCount(t, s, "SELECT count(*) FROM context_versions", 1001)
	p, err := s.Configure("read", Preview{}, "read")
	storeOK(t, err)
	p.Settings.MaxSnapshots = 10
	p.Settings.Mode = modeBlock

	// Seed a matching preview under a legacy operator before reopening.
	p.Deletes = p.Count - p.Settings.MaxSnapshots
	data, err := json.Marshal(p)
	storeOK(t, err)
	legacyHash := s.digest("preview", data)
	_, err = s.db.Exec(`INSERT INTO audit_events(at,request_id,event_type,action,reason,source,actor,preview_hash)
		VALUES (1,'legacy-preview','management','preview','success','management','admin',?)`, legacyHash)
	storeOK(t, err)
	storeOK(t, s.Close())
	s = openTestStore(t, cfg)
	if _, err := s.Configure("save", p, "legacy-save"); !errors.Is(err, ErrConflict) {
		t.Fatalf("accepted legacy preview: %v", err)
	}
	storeCount(t, s, "SELECT revision FROM guard_settings", 1)
	storeCount(t, s, "SELECT count(*) FROM audit_snapshots", 1000)

	p, err = s.Configure("preview", p, "preview")
	storeOK(t, err)
	if p.Deletes != 990 || p.Watermark != 1001 {
		t.Fatal("wrong preview counts")
	}
	tampered := p
	tampered.Settings.Warning = "different warning"
	if _, err := s.Configure("save", tampered, "tampered"); !errors.Is(err, ErrConflict) {
		t.Fatalf("accepted changed preview: %v", err)
	}
	storeExec(t, s, `CREATE TEMP TRIGGER no_prune BEFORE DELETE ON audit_snapshots BEGIN SELECT RAISE(ABORT,'fail'); END`)
	if _, err := s.Configure("save", p, "fail"); err == nil {
		t.Fatal("prune should fail")
	}
	storeCount(t, s, "SELECT revision FROM guard_settings", 1)
	storeCount(t, s, "SELECT count(*) FROM audit_snapshots", 1000)
	storeCount(t, s, "SELECT count(*) FROM audit_events WHERE action='delete_snapshot'", 1)
	storeExec(t, s, "DROP TRIGGER no_prune")
	_, err = s.Configure("save", p, "save")
	storeOK(t, err)
	storeCount(t, s, "SELECT count(*) FROM audit_snapshots", 10)
	storeCount(t, s, "SELECT min(id) FROM audit_snapshots", 992)
	storeCount(t, s, "SELECT count(*) FROM audit_events WHERE action='delete_snapshot' AND reason='capacity'", 991)
	storeCount(t, s, `SELECT count(*) FROM audit_events WHERE request_id='legacy-preview' AND actor='admin'
		AND preview_hash=(SELECT preview_hash FROM audit_events WHERE request_id='preview' AND actor='')`, 1)
	storeCount(t, s, `SELECT count(*) FROM audit_events WHERE request_id='legacy-save' AND result='conflict'
		AND actor='' AND target_version_id IS NULL AND flag_id IS NULL AND version_id IS NULL`, 1)

	var beforeView int
	storeOK(t, s.db.QueryRow("SELECT count(*) FROM audit_events").Scan(&beforeView))
	if plain, err := s.View(1); plain != nil || !errors.Is(err, ErrGone) {
		t.Fatalf("pruned version: %v", err)
	}
	storeCount(t, s, "SELECT count(*) FROM audit_events", beforeView)
	settings, hit, err := s.Hit(storeTurn(1002, 1))
	storeOK(t, err)
	if !hit || settings.Mode != modeBlock || settings.Revision != 2 {
		t.Fatal("lost flag or settings")
	}
	storeCount(t, s, "SELECT count(*) FROM audit_snapshots WHERE version_id=1", 0)
	storeCount(t, s, "SELECT count(*) FROM context_versions", 1001)
	storeExec(t, s, "UPDATE guard_settings SET max_snapshots=5")
	storeOK(t, s.Close())
	s = openTestStore(t, cfg)
	storeCount(t, s, "SELECT count(*) FROM audit_snapshots", 5)
	storeCount(t, s, "SELECT count(*) FROM audit_events WHERE reason='capacity'", 996)
}

func TestStoreFailure(t *testing.T) {
	for _, issue := range []string{"no permit", "same key", "short key", "public key"} {
		t.Run(issue, func(t *testing.T) {
			cfg := storeConfig(t)
			key := filepath.Join(cfg.Root, "keys", "audit.key")
			switch issue {
			case "no permit":
				storeOK(t, os.Remove(filepath.Join(cfg.Root, "data", "initialize")))
			case "same key":
				data, err := os.ReadFile(filepath.Join(cfg.Root, "keys", "index.key"))
				storeOK(t, err)
				storeOK(t, os.WriteFile(key, data, 0600))
			case "short key":
				storeOK(t, os.Truncate(key, keyBytes-1))
			case "public key":
				storeOK(t, os.Chmod(key, 0644))
			}
			if s, err := Open(cfg); err == nil {
				storeOK(t, s.Close())
				t.Fatal("unsafe initialization accepted")
			}
			if _, err := os.Stat(filepath.Join(cfg.Root, "data", "session-guard.db")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unapproved database created")
			}
		})
	}

	s := openTestStore(t, storeConfig(t))
	storeExec(t, s, `CREATE TEMP TRIGGER fail_event BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'fail'); END`)
	if err := s.Observe(storeTurn(1, 1), storeFailure); err == nil {
		t.Fatal("event write should fail")
	}
	for _, table := range []string{"flagged_sessions", "context_versions", "audit_snapshots", "audit_events"} {
		storeCount(t, s, "SELECT count(*) FROM "+table, 0)
	}
	storeExec(t, s, "DROP TRIGGER fail_event")
	storeOK(t, s.Observe(storeTurn(1, 1), storeFailure))
	for _, stmt := range []string{
		"DELETE FROM audit_events",
		"UPDATE audit_events SET action='overwrite'",
		"INSERT OR REPLACE INTO audit_events SELECT * FROM audit_events",
	} {
		if _, err := s.db.Exec(stmt); err == nil {
			t.Fatalf("append-only violation: %s", stmt)
		}
	}
	storeExec(t, s, "PRAGMA query_only=ON")
	for range 2 {
		plain, err := s.View(1)
		storeOK(t, err)
		if !bytes.Contains(plain, storeTurn(1, 1).Request) {
			t.Fatal("missing snapshot in read-only view")
		}
	}
	if plain, err := s.View(0); plain != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted invalid version")
	}
	storeExec(t, s, "PRAGMA query_only=OFF")
	storeCount(t, s, "SELECT count(*) FROM audit_events", 1)

	// Force a deferred foreign-key violation at COMMIT.
	storeExec(t, s, `CREATE TEMP TRIGGER fail_commit AFTER INSERT ON audit_events BEGIN
		INSERT INTO context_versions(flag_id,context_hash,first_request_id,created_at,incomplete)
		VALUES(-1,zeroblob(32),'fail',0,0); END`)
	storeExec(t, s, "PRAGMA defer_foreign_keys=ON")
	change := Preview{Settings: Settings{Mode: modeBlock, Warning: defaultWarning, MaxSnapshots: defaultLimit, Revision: 1}}
	if saved, err := s.Configure("save", change, "commit"); saved != (Preview{}) || err == nil {
		t.Fatal("returned uncommitted settings")
	}
	storeCount(t, s, "SELECT revision FROM guard_settings", 1)
	storeExec(t, s, "PRAGMA defer_foreign_keys=ON")
	if settings, hit, err := s.Hit(storeTurn(2, 2)); err == nil || hit || settings != (Settings{}) {
		t.Fatal("returned uncommitted hit")
	}
	storeExec(t, s, "DROP TRIGGER fail_commit")
	storeCount(t, s, "SELECT count(*) FROM audit_events", 1)
	storeCount(t, s, "SELECT hit_count FROM flagged_sessions", 0)
	storeCount(t, s, "SELECT count(*) FROM audit_snapshots", 1)
	storeExec(t, s, "UPDATE context_versions SET first_request_id='other'")
	if plain, err := s.View(1); plain != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatal("accepted forged request ID")
	}
	storeExec(t, s, "UPDATE context_versions SET first_request_id='request-1'")
	storeExec(t, s, "UPDATE audit_snapshots SET ciphertext=zeroblob(length(ciphertext))")
	if plain, err := s.View(1); plain != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatal("accepted tampered ciphertext")
	}
	storeCount(t, s, "SELECT count(*) FROM audit_events", 1)
	if err := s.write(func(tx *sql.Tx) error {
		if err := tx.Rollback(); err != nil {
			return err
		}
		return errMiss
	}); !errors.Is(err, sql.ErrTxDone) || err == errMiss {
		t.Fatal("rollback failure masked")
	}

	storeExec(t, s, "UPDATE guard_settings SET warning=' '")
	if _, err := s.Configure("read", Preview{}, "bad-settings"); !errors.Is(err, ErrUnavailable) {
		t.Fatal("invalid settings accepted")
	}
	storeCount(t, s, `SELECT count(*) FROM audit_events WHERE result='unavailable' AND action='read'`, 1)

	for _, issue := range []string{"missing", "reinitialize", "schema", "index.key", "audit.key", "mode", "symlink", "hardlink", "directory", "wal"} {
		t.Run(issue, func(t *testing.T) {
			cfg := storeConfig(t)
			db := filepath.Join(cfg.Root, "data", "session-guard.db")
			index := filepath.Join(cfg.Root, "keys", "index.key")
			s := openTestStore(t, cfg)
			if issue == "schema" {
				storeExec(t, s, "DROP TRIGGER immutable_events")
			}
			storeOK(t, s.Close())
			switch issue {
			case "missing":
				storeOK(t, os.Remove(db))
			case "reinitialize":
				storeOK(t, os.WriteFile(filepath.Join(cfg.Root, "data", "initialize"), nil, 0600))
			case "audit.key", "index.key":
				storeOK(t, os.WriteFile(filepath.Join(cfg.Root, "keys", issue), bytes.Repeat([]byte{1}, keyBytes), 0600))
			case "mode":
				storeOK(t, os.Chmod(db, 0644))
			case "symlink":
				storeOK(t, os.Rename(index, index+".orig"))
				storeOK(t, os.Symlink(index+".orig", index))
			case "hardlink":
				storeOK(t, os.Link(db, db+".link"))
			case "directory":
				storeOK(t, os.Chmod(filepath.Join(cfg.Root, "data"), 0755))
			case "wal":
				storeOK(t, os.Symlink(index, db+"-wal"))
			}
			if reopened, err := Open(cfg); err == nil {
				storeOK(t, reopened.Close())
				t.Fatal("unsafe reopen accepted")
			}
			if _, err := os.Stat(db); issue == "missing" && !errors.Is(err, os.ErrNotExist) {
				t.Fatal("lost database was recreated")
			}
		})
	}
}
