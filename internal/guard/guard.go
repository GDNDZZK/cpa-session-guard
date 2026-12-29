package guard

import (
	"bytes"
	"log"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	api "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	turnTTL         = 15 * time.Minute
	maxPendingTurns = 1024
	maxPendingBytes = 64 << 20
	maxTurnBytes    = 6 << 20
	// Reserve space for bounded output, the manifest and one unfinished frame.
	streamReserve = 1 << 20
)

type Guard struct {
	cfg     Config
	backend Backend
	actors  map[[32]byte]Actor

	mu      sync.Mutex
	pending map[string]*pendingTurn
	bytes   int
	fault   atomic.Bool
	gaps    atomic.Uint64

	stop      chan struct{}
	worker    sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

type pendingTurn struct {
	*Turn
	expires  time.Time
	reserved int
	next     int
	partial  []byte
	lost     bool
	event    string
	terminal bool
	failure  Failure
}

var sessionField = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func New(cfg Config) (*Guard, error) {
	g := &Guard{cfg: cfg}
	if !cfg.Active {
		return g, nil
	}
	if !filepath.IsAbs(cfg.Root) || !sessionField.MatchString(cfg.SessionHeader) {
		return nil, ErrInvalid
	}
	switch http.CanonicalHeaderKey(cfg.SessionHeader) {
	case "Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", operatorHeader:
		return nil, ErrInvalid
	}
	actors, allowed, err := loadActors(cfg.Root)
	if err != nil {
		return nil, err
	}
	if cfg.Audit && !allowed {
		return nil, ErrDenied
	}
	backend, err := Open(cfg)
	if err != nil {
		return nil, err
	}
	g.actors, g.backend = actors, backend
	g.pending = make(map[string]*pendingTurn)
	g.stop = make(chan struct{})
	g.worker.Go(g.reap)
	return g, nil
}

func (g *Guard) reap() {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case now := <-tick.C:
			g.sweep(now)
		case <-g.stop:
			return
		}
	}
}

// The ABI detaches the instance and waits for callbacks before Close.
func (g *Guard) Close() error {
	if !g.cfg.Active {
		return nil
	}
	g.closeOnce.Do(func() {
		close(g.stop)
		g.worker.Wait()
		g.gaps.Add(uint64(len(g.pending)))
		clear(g.pending)
		g.bytes = 0
		g.closeErr = g.backend.Close()
	})
	return g.closeErr
}

func (g *Guard) sweep(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for id, p := range g.pending {
		if !now.Before(p.expires) {
			delete(g.pending, id)
			g.bytes -= p.reserved
			g.gaps.Add(1)
		}
	}
}

func (g *Guard) storageFault() {
	if !g.fault.Swap(true) {
		log.Print("session guard: storage failure; protected requests suspended")
	}
}

func (g *Guard) Before(r api.RequestInterceptRequest) api.RequestInterceptResponse {
	if !g.cfg.Active {
		return api.RequestInterceptResponse{}
	}
	key, ok := Extract(r, g.cfg.SessionHeader)
	if !ok {
		return api.RequestInterceptResponse{}
	}
	if g.fault.Load() {
		return unavailable()
	}
	t, err := Capture(r, key, g.cfg.Audit)
	if err != nil {
		return unavailable()
	}
	s, hit, err := g.backend.Hit(t)
	if err != nil {
		g.storageFault()
		return unavailable()
	}
	if hit {
		return reply(t, s)
	}
	if !g.register(t) {
		return unavailable()
	}
	return api.RequestInterceptResponse{}
}

func (g *Guard) register(t *Turn) bool {
	reserved := len(t.Request) + len(t.ID) + len(t.Key.Model) + len(t.Key.Session) + len(t.PreviousRef)
	for _, list := range [][]string{t.Missing, t.Redactions, t.Refs} {
		for _, value := range list {
			reserved += len(value)
		}
	}
	if t.Stream && g.cfg.Audit {
		reserved += streamReserve
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if p := g.pending[t.ID]; p != nil {
		return p.Key == t.Key && p.Stream == t.Stream && p.Endpoint == t.Endpoint
	}
	full := len(g.pending) >= maxPendingTurns || g.bytes+reserved > maxPendingBytes
	if full || reserved > maxTurnBytes || g.fault.Load() {
		return false
	}
	g.pending[t.ID] = &pendingTurn{Turn: t, reserved: reserved, expires: time.Now().Add(turnTTL)}
	g.bytes += reserved
	return true
}

func (g *Guard) Chunk(r api.StreamChunkInterceptRequest) api.StreamChunkInterceptResponse {
	if r.ChunkIndex == api.StreamChunkHeaderInitIndex {
		return api.StreamChunkInterceptResponse{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.pending[r.RequestID]
	if p == nil || !p.Stream || p.lost {
		return api.StreamChunkInterceptResponse{}
	}
	if r.ChunkIndex != p.next || !p.consume(r.Body, g.cfg.Audit) {
		p.loseStream()
		g.gaps.Add(1)
	}
	p.next++
	return api.StreamChunkInterceptResponse{}
}

func (p *pendingTurn) loseStream() {
	p.lost, p.Truncated = true, true
	p.partial = nil
	p.failure = Failure{}
}

func (p *pendingTurn) consume(chunk []byte, audit bool) bool {
	if len(chunk)+len(p.partial) > maxFrameBytes {
		return false
	}
	if len(p.partial) != 0 {
		chunk = append(p.partial, chunk...)
		p.partial = nil
	}
	if bytes.Contains(chunk, []byte("\r\n")) {
		chunk = bytes.ReplaceAll(chunk, []byte("\r\n"), []byte("\n"))
	}
	for len(chunk) > 0 {
		frame, rest, ended := bytes.Cut(chunk, []byte("\n\n"))
		if !p.frame(frame, audit) {
			if ended || !audit {
				return false
			}
			p.partial = bytes.Clone(frame)
		}
		chunk = rest
	}
	return true
}

func sseData(frame []byte) (string, []byte, bool) {
	var name string
	var data []byte
	for line := range bytes.SplitSeq(frame, []byte("\n")) {
		field, value, found := bytes.Cut(line, []byte(":"))
		if !found {
			return "", nil, false
		}
		switch string(field) {
		case "event":
			if name != "" {
				return "", nil, false
			}
			name = string(bytes.TrimSpace(value))
			if name == "" {
				return "", nil, false
			}
		case "data":
			data = append(data, bytes.TrimPrefix(value, []byte(" "))...)
			data = append(data, '\n')
		case "", "id", "retry":
		default:
			return "", nil, false
		}
	}
	return name, data, true
}

// CPA may deliver event: and data: as separate chunks without line endings.
// Only keep a terminal event name or a fixed non-error marker.
func eventClass(name string) string {
	switch name {
	case "error", "response.failed":
		return name
	default:
		return "other"
	}
}

func (p *pendingTurn) frame(frame []byte, audit bool) bool {
	frame = bytes.TrimSpace(frame)
	if len(frame) == 0 {
		return true
	}
	var name string
	data := frame
	if frame[0] != '{' {
		var ok bool
		name, data, ok = sseData(frame)
		if !ok || (name != "" && p.event != "") {
			return false
		}
		if data == nil {
			if name == "" {
				return true
			}
			class := eventClass(name)
			prefix := strings.HasPrefix("response.failed", name) || strings.HasPrefix("error", name)
			if class == "other" && prefix {
				return false
			}
			p.event = class
			return true
		}
		data = bytes.TrimSpace(data)
	}
	if bytes.Equal(data, []byte("[DONE]")) {
		p.terminal = true
		return p.event == "" && name == ""
	}
	obj, ok := uniqueObject(data)
	kind, _ := obj["type"].(string)
	inlineMismatch := name != "" && kind != name
	splitMismatch := p.event != "" && eventClass(kind) != p.event
	if !ok || p.terminal || inlineMismatch || splitMismatch {
		return false
	}
	p.event = ""
	if audit {
		p.Append(data, time.Now().UTC())
	}
	switch kind {
	case "error", "response.failed":
		p.terminal = true
		p.failure, _ = policyObject(obj, 0, streamSource)
	case "response.completed", "response.done", "response.incomplete":
		p.terminal = true
	}
	return true
}

func (g *Guard) take(id string) *pendingTurn {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.pending[id]
	if p == nil {
		return nil
	}
	delete(g.pending, id)
	g.bytes -= p.reserved
	if !time.Now().Before(p.expires) {
		g.gaps.Add(1)
		return nil
	}
	if len(p.partial) != 0 {
		p.loseStream()
		g.gaps.Add(1)
	}
	return p
}

func (g *Guard) Complete(r api.RequestCompletion) {
	p := g.take(r.RequestID)
	if p == nil || r.Outcome != api.RequestCompletionFailed {
		return
	}
	f, ok := p.evidence(r)
	if !ok {
		g.gaps.Add(1)
		return
	}
	if err := g.backend.Observe(p.Turn, f); err != nil {
		g.storageFault()
	}
}

func (p *pendingTurn) evidence(r api.RequestCompletion) (Failure, bool) {
	if len(r.Error) > maxFrameBytes {
		return Failure{}, false
	}
	if !p.terminal {
		return policy([]byte(r.Error), r.StatusCode, lifecycleSource)
	}
	f := p.failure
	if f.Code == "" || r.StatusCode == http.StatusTooManyRequests || r.StatusCode == http.StatusUnauthorized {
		return Failure{}, false
	}
	if failureStatus(r.StatusCode) {
		if f.Status != 0 && f.Status != r.StatusCode {
			return Failure{}, false
		}
		f.Status = r.StatusCode
	}
	if r.Error != "" {
		other, ok := policy([]byte(r.Error), r.StatusCode, lifecycleSource)
		if !ok || other.Code != f.Code {
			return Failure{}, false
		}
	}
	return f, true
}
