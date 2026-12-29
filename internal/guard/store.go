package guard

import (
	"crypto/cipher"
	"crypto/hmac"
	"database/sql"
	_ "embed"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	_ "modernc.org/sqlite"
)

const (
	modeBlock      = "block"
	modeWarning    = "warning"
	defaultWarning = "⚠️ This session has been flagged locally. Please compact the conversation context."
	defaultLimit   = 1000
	schemaVersion  = 1
)

//go:embed schema.sql
var schema string

type Store struct {
	db       *sql.DB
	indexKey []byte
	aead     cipher.AEAD
	keyID    string
	audit    bool
}

func checkPrivateDir(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(path) || resolved != filepath.Clean(path) {
		return ErrInvalid
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode() != os.ModeDir|0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return ErrInvalid
	}
	return nil
}

func checkPrivateFile(info os.FileInfo, readOnlyOK bool) error {
	stat := info.Sys().(*syscall.Stat_t)
	if stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return ErrInvalid
	}
	if info.Mode() != 0600 && !(readOnlyOK && info.Mode() == 0400) {
		return ErrInvalid
	}
	return nil
}

func readPrivateFile(path string, maxSize int64) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil {
		err = checkPrivateFile(info, true)
	}
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err = errors.Join(err, file.Close()); err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSize {
		return nil, ErrInvalid
	}
	return data, nil
}

func (s *Store) loadKeys(dir string) error {
	readKey := func(name string) ([]byte, error) {
		key, err := readPrivateFile(filepath.Join(dir, name), keyBytes)
		if err != nil {
			return nil, err
		}
		if len(key) != keyBytes || hmac.Equal(key, make([]byte, keyBytes)) {
			return nil, ErrInvalid
		}
		return key, nil
	}
	index, err := readKey("index.key")
	if err != nil {
		return err
	}
	audit, err := readKey("audit.key")
	if err != nil {
		return err
	}
	defer clear(audit)
	if hmac.Equal(index, audit) {
		return ErrInvalid
	}
	s.indexKey = index
	return s.setAuditKey(audit)
}

func checkDatabaseFiles(path string, creating bool) error {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		info, err := os.Lstat(path + suffix)
		if errors.Is(err, os.ErrNotExist) && (creating || suffix != "") {
			continue
		}
		if err != nil {
			return err
		}
		if creating {
			return ErrConflict
		}
		if err := checkPrivateFile(info, false); err != nil {
			return err
		}
	}
	return nil
}

func prepareDatabase(path, permit string) (bool, error) {
	info, err := os.Lstat(permit)
	if errors.Is(err, os.ErrNotExist) {
		return false, checkDatabaseFiles(path, false)
	}
	if err != nil {
		return false, err
	}
	if err := checkPrivateFile(info, false); err != nil || info.Size() != 0 {
		return false, ErrInvalid
	}
	if err := checkDatabaseFiles(path, true); err != nil {
		return false, err
	}
	// SQLite inherits 0600 for sidecars. Never change the host process umask.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return false, err
	}
	return true, errors.Join(file.Chmod(0600), file.Close())
}

func consumePermit(path string) error {
	if err := os.Remove(path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func Open(cfg Config) (*Store, error) {
	keys := filepath.Join(cfg.Root, "keys")
	data := filepath.Join(cfg.Root, "data")
	for _, dir := range []string{cfg.Root, keys, data} {
		if err := checkPrivateDir(dir); err != nil {
			return nil, err
		}
	}
	s := &Store{audit: cfg.Audit}
	if err := s.loadKeys(keys); err != nil {
		return nil, err
	}
	path := filepath.Join(data, "session-guard.db")
	permit := filepath.Join(data, "initialize")
	creating, err := prepareDatabase(path, permit)
	if err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: path}
	dsn.RawQuery = url.Values{
		"mode": {"rw"}, "_txlock": {"immediate"},
		"_pragma": {
			"busy_timeout(5000)", "foreign_keys(ON)", "journal_mode(WAL)", "synchronous(FULL)",
			"temp_store(MEMORY)", "trusted_schema(OFF)", "secure_delete(ON)",
			"recursive_triggers(ON)", // Also reject REPLACE's implicit DELETE on audit_events.
		},
	}.Encode()
	s.db, err = sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	s.db.SetMaxOpenConns(1)
	err = s.write(func(tx *sql.Tx) error { return s.start(tx, creating) })
	if err == nil {
		err = checkDatabaseFiles(path, false)
	}
	if err == nil && creating {
		err = consumePermit(permit)
	}
	if err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

func (s *Store) start(tx *sql.Tx, creating bool) error {
	var journal string
	if err := tx.QueryRow("PRAGMA journal_mode").Scan(&journal); err != nil {
		return err
	}
	if journal != "wal" {
		return ErrUnavailable
	}
	if creating {
		if _, err := tx.Exec(schema); err != nil {
			return err
		}
	}
	var version int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version != schemaVersion {
		return ErrInvalid
	}
	// Bind the sentinel to both keys and the actual tables, indexes and triggers.
	var ddl string
	err := tx.QueryRow(`SELECT group_concat(sql, char(0) ORDER BY type,name)
		FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'`).Scan(&ddl)
	if err != nil {
		return err
	}
	check := s.digest("schema", []byte(s.keyID+ddl))
	if creating {
		_, err := tx.Exec(`INSERT INTO guard_settings(id, revision, mode, warning, max_snapshots, key_check)
			VALUES (1, 1, ?, ?, ?, ?)`, modeWarning, defaultWarning, defaultLimit, check)
		return err
	}
	var stored []byte
	if err := tx.QueryRow("SELECT key_check FROM guard_settings WHERE id=1").Scan(&stored); err != nil {
		return err
	}
	if !hmac.Equal(check, stored) {
		return ErrUnavailable
	}
	settings, err := readSettings(tx)
	if err != nil {
		return err
	}
	return s.prune(tx, settings.MaxSnapshots)
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) write(fn func(*sql.Tx) error) (err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if tx != nil {
			if rb := tx.Rollback(); rb != nil {
				err = errors.Join(err, rb)
			}
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	err = tx.Commit()
	tx = nil
	return err
}

func (s *Store) Hit(t *Turn) (Settings, bool, error) {
	var settings Settings
	err := s.write(func(tx *sql.Tx) error {
		var err error
		settings, err = readSettings(tx)
		if err != nil {
			return err
		}
		return s.record(tx, t, nil, settings)
	})
	if err == errMiss {
		return Settings{}, false, nil
	}
	if err != nil {
		return Settings{}, false, err
	}
	return settings, true, nil
}

func (s *Store) Observe(t *Turn, f Failure) error {
	return s.write(func(tx *sql.Tx) error {
		settings, err := readSettings(tx)
		if err != nil {
			return err
		}
		return s.record(tx, t, &f, settings)
	})
}

var errMiss = errors.New("not flagged")

const requestEvents = "event_type IN ('flag', 'repeat', 'hit')"

func (s *Store) record(tx *sql.Tx, t *Turn, f *Failure, settings Settings) error {
	session := s.digest("session", []byte(t.Key.Session))
	var duplicate bool
	err := tx.QueryRow(`SELECT session_hash=? AND model=? AND system_hash=?
		FROM audit_events e JOIN flagged_sessions s ON s.id=e.flag_id
		WHERE request_id=? AND `+requestEvents, session, t.Key.Model, t.Key.System[:], t.ID).Scan(&duplicate)
	if err == nil {
		if !duplicate {
			return ErrInvalid
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	now := time.Now().UnixMicro()
	var flagID int64
	var code string
	kind, action, reason, source := "hit", settings.Mode, "session_flagged", "local"
	if f == nil {
		err = tx.QueryRow(`UPDATE flagged_sessions SET hit_count=hit_count+1, last_hit_at=?
			WHERE session_hash=? AND model=? AND system_hash=? RETURNING id, first_code`,
			now, session, t.Key.Model, t.Key.System[:]).Scan(&flagID, &code)
		if errors.Is(err, sql.ErrNoRows) {
			return errMiss
		}
	} else {
		err = tx.QueryRow(`INSERT INTO flagged_sessions (session_hash,model,system_hash,first_request_id,
			first_code,first_source,first_status,flagged_at,last_observed_at) VALUES (?,?,?,?,?,?,?,?,?)
			ON CONFLICT(session_hash,model,system_hash) DO UPDATE SET
			observation_count=observation_count+1, last_observed_at=excluded.last_observed_at
			RETURNING id, iif(observation_count=1, 'flag', 'repeat')`, session, t.Key.Model, t.Key.System[:],
			t.ID, f.Code, f.Source, f.Status, now, now).Scan(&flagID, &kind)
		action, reason, source, code = "preserve_error", kind, f.Source, f.Code
	}
	if err != nil {
		return err
	}

	var versionID int64
	var inserted bool
	if s.audit {
		versionID, inserted, err = s.version(tx, flagID, now, t, f)
		if err != nil {
			return err
		}
	}
	_, err = tx.Exec(`INSERT INTO audit_events(at,flag_id,version_id,request_id,event_type,action,
		reason,code,endpoint,source,changed) VALUES (?,?,NULLIF(?,0),?,?,?,?,?,?,?,
		? > 0 AND ? != (SELECT MIN(id) FROM context_versions WHERE flag_id=?))`,
		now, flagID, versionID, t.ID, kind, action, reason, code, t.Endpoint, source, versionID, versionID, flagID)
	if err != nil || !inserted {
		return err
	}
	return s.prune(tx, settings.MaxSnapshots)
}

func (s *Store) version(tx *sql.Tx, flagID, now int64, t *Turn, f *Failure) (int64, bool, error) {
	digest := s.digest("context-original-v1", t.Request)
	var id int64
	err := tx.QueryRow(`SELECT id FROM context_versions WHERE flag_id=? AND context_hash=?`, flagID, digest).Scan(&id)
	if !errors.Is(err, sql.ErrNoRows) {
		return id, false, err
	}
	err = tx.QueryRow(`INSERT INTO context_versions(flag_id,context_hash,first_request_id,created_at,incomplete)
		VALUES (?,?,?,?,?) RETURNING id`, flagID, digest, t.ID, now, incomplete(t)).Scan(&id)
	if err != nil {
		return 0, false, err
	}
	nonce, ciphertext, err := s.seal(t, f, id)
	if err != nil {
		return 0, false, err
	}
	_, err = tx.Exec(`INSERT INTO audit_snapshots(version_id,created_at,format,key_id,nonce,ciphertext)
		VALUES (?,?,?,?,?,?)`, id, now, snapshotFormat, s.keyID, nonce, ciphertext)
	return id, true, err
}
