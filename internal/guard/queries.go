package guard

import (
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	defaultPageSize = 50
	maxPageSize     = 100
	warningLimit    = 1024
	viewAction      = "view_snapshot"
)

func (s *Store) prune(tx *sql.Tx, limit int) error {
	var excess int
	if err := tx.QueryRow(`SELECT count(*)-? FROM audit_snapshots`, limit).Scan(&excess); err != nil {
		return err
	}
	if excess <= 0 {
		return nil
	}
	_, err := tx.Exec(`INSERT INTO audit_events(at,flag_id,version_id,request_id,event_type,action,reason,source)
		SELECT ?,v.flag_id,v.id,v.first_request_id,'snapshot_pruned','delete_snapshot','capacity','local'
		FROM audit_snapshots s JOIN context_versions v ON v.id=s.version_id
		ORDER BY s.created_at,s.id LIMIT ?`, time.Now().UnixMicro(), excess)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`DELETE FROM audit_snapshots WHERE id IN
		(SELECT id FROM audit_snapshots ORDER BY created_at,id LIMIT ?)`, excess)
	return err
}

func eventCursor(e Event) string {
	return strconv.FormatInt(e.At.UnixMicro(), 10) + "." + strconv.FormatInt(e.ID, 10)
}

func (s *Store) List(a Actor, q Filter) (Page, error) {
	if a.ID == "" {
		return Page{}, ErrDenied
	}
	if q.Limit == 0 {
		q.Limit = defaultPageSize
	}
	if q.Limit < 1 || q.Limit > maxPageSize || (!q.To.IsZero() && q.From.After(q.To)) {
		return Page{}, ErrInvalid
	}
	query := `SELECT e.id,e.at,coalesce(e.version_id,0),coalesce(f.hit_count,0),
		substr(hex(f.session_hash),1,12),e.request_id,coalesce(f.model,''),e.code,e.action,e.reason,e.source,
		CASE WHEN v.id IS NULL THEN 'not_collected' WHEN s.id IS NULL THEN 'pruned' ELSE 'available' END,
		e.changed,coalesce(v.incomplete,0)
		FROM audit_events e LEFT JOIN flagged_sessions f ON f.id=e.flag_id
		LEFT JOIN context_versions v ON v.id=e.version_id
		LEFT JOIN audit_snapshots s ON s.version_id=v.id WHERE 1=1`
	var args []any
	if q.Session != "" {
		query += " AND f.session_hash=?"
		args = append(args, s.digest("session", []byte(q.Session)))
	}
	for _, param := range []struct{ column, value string }{
		{"e.request_id", q.RequestID}, {"f.model", q.Model}, {"e.code", q.Code}, {"e.action", q.Action},
	} {
		if param.value != "" {
			query += " AND " + param.column + "=?"
			args = append(args, param.value)
		}
	}
	if !q.From.IsZero() {
		query += " AND e.at>=?"
		args = append(args, q.From.UnixMicro())
	}
	if !q.To.IsZero() {
		query += " AND e.at<=?"
		args = append(args, q.To.UnixMicro())
	}
	if q.Cursor != "" {
		ts, seq, _ := strings.Cut(q.Cursor, ".")
		at, atErr := strconv.ParseInt(ts, 10, 64)
		id, idErr := strconv.ParseInt(seq, 10, 64)
		if atErr != nil || idErr != nil || id <= 0 {
			return Page{}, ErrInvalid
		}
		query += " AND (e.at,e.id)<(?,?)"
		args = append(args, at, id)
	}
	query += " ORDER BY e.at DESC,e.id DESC LIMIT ?"
	rows, err := s.db.Query(query, append(args, q.Limit+1)...)
	if err != nil {
		return Page{}, err
	}
	page := Page{Events: make([]Event, 0, q.Limit)}
	for rows.Next() {
		var e Event
		var at int64
		err := rows.Scan(&e.ID, &at, &e.VersionID, &e.Hits, &e.SessionMask, &e.RequestID, &e.Model,
			&e.Code, &e.Action, &e.Reason, &e.Source, &e.State, &e.Changed, &e.Incomplete)
		if err != nil {
			return Page{}, errors.Join(err, rows.Close())
		}
		if len(page.Events) == q.Limit {
			page.Next = eventCursor(page.Events[q.Limit-1])
			break
		}
		e.At = time.UnixMicro(at).UTC()
		page.Events = append(page.Events, e)
	}
	if err := errors.Join(rows.Close(), rows.Err()); err != nil {
		return Page{}, err
	}
	return page, nil
}

func logManagement(tx *sql.Tx, actor, requestID, action string, target int64, preview []byte, result error) error {
	if actor == "" {
		actor = "anonymous"
	}
	var outcome string
	switch result {
	case nil:
		outcome = "success"
	case ErrUnavailable:
		outcome = "unavailable"
		if action == viewAction {
			outcome = "decrypt_error"
		}
	case ErrDenied:
		outcome = "denied"
	case ErrGone:
		outcome = "gone"
	case ErrInvalid:
		outcome = "invalid"
	case ErrConflict:
		outcome = "conflict"
	default:
		return result // SQL failure: roll back, not a business refusal.
	}
	_, err := tx.Exec(`INSERT INTO audit_events(at,flag_id,version_id,target_version_id,request_id,event_type,
		action,reason,source,actor,result,preview_hash) VALUES (?,
		(SELECT flag_id FROM context_versions WHERE id=?),(SELECT id FROM context_versions WHERE id=?),
		NULLIF(?,0),?,'management',?,?,'management',?,?,?)`,
		time.Now().UnixMicro(), target, target, target, requestID, action, outcome, actor, outcome, preview)
	return err
}

func (s *Store) decrypt(tx *sql.Tx, a Actor, id int64) ([]byte, error) {
	if a.ID == "" || !a.View {
		return nil, ErrDenied
	}
	if id <= 0 {
		return nil, ErrInvalid
	}
	var requestID, keyID string
	var format int
	var nonce, ciphertext []byte
	err := tx.QueryRow(`SELECT v.first_request_id,s.format,s.key_id,s.nonce,s.ciphertext
		FROM context_versions v JOIN audit_snapshots s ON v.id=s.version_id WHERE v.id=?`, id).
		Scan(&requestID, &format, &keyID, &nonce, &ciphertext)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrGone
	}
	if err != nil {
		return nil, err
	}
	if format != snapshotFormat || keyID != s.keyID {
		return nil, ErrUnavailable
	}
	return s.unseal(id, requestID, nonce, ciphertext)
}

func (s *Store) View(a Actor, id int64, requestID string) (json.RawMessage, error) {
	var plain []byte
	var result error
	err := s.write(func(tx *sql.Tx) error {
		plain, result = s.decrypt(tx, a, id)
		return logManagement(tx, a.ID, requestID, viewAction, id, nil, result)
	})
	if err != nil {
		clear(plain)
		return nil, err
	}
	return plain, result
}

func validSettings(p Settings) bool {
	if p.Mode != modeWarning && p.Mode != modeBlock {
		return false
	}
	if p.MaxSnapshots <= 0 || p.Revision <= 0 || strings.TrimSpace(p.Warning) == "" {
		return false
	}
	if !utf8.ValidString(p.Warning) || utf8.RuneCountInString(p.Warning) > warningLimit {
		return false
	}
	for _, r := range p.Warning {
		if unicode.IsControl(r) && r != '\n' && r != '\t' && r != '\r' {
			return false
		}
	}
	return true
}

func readSettings(tx *sql.Tx) (Settings, error) {
	var p Settings
	err := tx.QueryRow(`SELECT mode,warning,max_snapshots,revision FROM guard_settings WHERE id=1`).
		Scan(&p.Mode, &p.Warning, &p.MaxSnapshots, &p.Revision)
	if err != nil {
		return Settings{}, err
	}
	if !validSettings(p) {
		return Settings{}, ErrUnavailable
	}
	return p, nil
}

func previewSettings(tx *sql.Tx, settings Settings) (Preview, error) {
	p := Preview{Settings: settings}
	err := tx.QueryRow(`SELECT count(*),coalesce(max(id),0) FROM audit_snapshots`).Scan(&p.Count, &p.Watermark)
	p.Deletes = max(0, p.Count-settings.MaxSnapshots)
	return p, err
}

func (s *Store) configure(tx *sql.Tx, a Actor, op string, p Preview) (Preview, []byte, error) {
	if a.ID == "" || !a.Admin {
		return Preview{}, nil, ErrDenied
	}
	current, err := readSettings(tx)
	if err != nil {
		return Preview{}, nil, err
	}
	if op == "read" {
		state, err := previewSettings(tx, current)
		return state, nil, err
	}
	target := p.Settings
	if !validSettings(target) {
		return Preview{}, nil, ErrInvalid
	}
	if target.Revision != current.Revision {
		return Preview{}, nil, ErrConflict
	}
	fresh, err := previewSettings(tx, target)
	if err != nil {
		return Preview{}, nil, err
	}
	data, err := json.Marshal(fresh)
	if err != nil {
		return Preview{}, nil, err
	}
	digest := s.digest("preview", data)
	if op == "preview" {
		return fresh, digest, nil
	}
	if target.MaxSnapshots < current.MaxSnapshots {
		if p != fresh {
			return Preview{}, nil, ErrConflict
		}
		var confirmed []byte
		err := tx.QueryRow(`SELECT preview_hash FROM audit_events WHERE actor=? AND preview_hash IS NOT NULL
			ORDER BY id DESC LIMIT 1`, a.ID).Scan(&confirmed)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return Preview{}, nil, err
		}
		if !hmac.Equal(confirmed, digest) {
			return Preview{}, nil, ErrConflict
		}
	}
	target.Revision++
	_, err = tx.Exec(`UPDATE guard_settings SET mode=?,warning=?,max_snapshots=?,revision=? WHERE id=1`,
		target.Mode, target.Warning, target.MaxSnapshots, target.Revision)
	if err != nil {
		return Preview{}, nil, err
	}
	if target.MaxSnapshots < current.MaxSnapshots {
		if err := s.prune(tx, target.MaxSnapshots); err != nil {
			return Preview{}, nil, err
		}
	}
	state, err := previewSettings(tx, target)
	return state, nil, err
}

func (s *Store) Configure(a Actor, op string, p Preview, requestID string) (Preview, error) {
	if op != "read" && op != "preview" && op != "save" {
		return Preview{}, ErrInvalid
	}
	var out Preview
	var result error
	err := s.write(func(tx *sql.Tx) error {
		var digest []byte
		out, digest, result = s.configure(tx, a, op, p)
		return logManagement(tx, a.ID, requestID, op, 0, digest, result)
	})
	if err != nil {
		return Preview{}, err
	}
	return out, result
}
