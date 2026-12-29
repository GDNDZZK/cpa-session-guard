package guard

import (
	"encoding/json"
	"errors"
	"time"
)

var (
	ErrInvalid     = errors.New("invalid request")
	ErrDenied      = errors.New("access denied")
	ErrGone        = errors.New("snapshot unavailable")
	ErrConflict    = errors.New("settings conflict")
	ErrUnavailable = errors.New("guard unavailable")
)

type Config struct {
	Root, SessionHeader string
	Active, Audit       bool
}

type Key struct {
	Session, Model string
	System         [32]byte
}

type Turn struct {
	ID, Endpoint              string
	Key                       Key
	Stream                    bool
	Request, Output           json.RawMessage
	Missing, Redactions, Refs []string
	Truncated                 bool
	PreviousRef               string
}

type Failure struct {
	Code   string          `json:"code"`
	Source string          `json:"source"`
	Status int             `json:"status"`
	Detail json.RawMessage `json:"detail"`
}

type Settings struct {
	Mode         string `json:"mode"`
	Warning      string `json:"warning"`
	MaxSnapshots int    `json:"max_snapshots"`
	Revision     int64  `json:"revision"`
}

type Actor struct {
	ID          string
	View, Admin bool
}

type Filter struct {
	Session   string    `json:"session"`
	RequestID string    `json:"request_id"`
	Model     string    `json:"model"`
	Code      string    `json:"code"`
	Action    string    `json:"action"`
	Cursor    string    `json:"cursor"`
	From      time.Time `json:"from"`
	To        time.Time `json:"to"`
	Limit     int       `json:"limit"`
}

type Page struct {
	Events []Event `json:"events"`
	Next   string  `json:"next"`
}

type Event struct {
	ID          int64     `json:"id"`
	VersionID   int64     `json:"version_id"`
	Hits        int64     `json:"hits"`
	At          time.Time `json:"at"`
	SessionMask string    `json:"session_mask"`
	RequestID   string    `json:"request_id"`
	Model       string    `json:"model"`
	Code        string    `json:"code"`
	Action      string    `json:"action"`
	Reason      string    `json:"reason"`
	Source      string    `json:"source"`
	State       string    `json:"state"`
	Changed     bool      `json:"changed"`
	Incomplete  bool      `json:"incomplete"`
}

type Preview struct {
	Settings  Settings `json:"settings"`
	Count     int      `json:"count"`
	Deletes   int      `json:"deletes"`
	Watermark int64    `json:"watermark"`
}

type Backend interface {
	Hit(t *Turn) (Settings, bool, error)
	Observe(t *Turn, f Failure) error
	List(a Actor, q Filter) (Page, error)
	View(a Actor, id int64, requestID string) (json.RawMessage, error)
	Configure(a Actor, op string, p Preview, requestID string) (Preview, error)
	Close() error
}
