package guard

import (
	"bytes"
	"encoding/json"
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
	cfg          Config
	backend      Backend
	lookup       func(string) (int64, error)
	fallbackOnce sync.Once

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
	expires    time.Time
	reserved   int
	next       int
	partial    []byte
	lost       bool
	event      string
	terminal   bool
	outputSeen bool
	failure    Failure
}

var sessionField = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func New(cfg Config, lookup func(string) (int64, error)) (*Guard, error) {
	if cfg.WarningContextFallback == 0 {
		cfg.WarningContextFallback = DefaultWarningContextFallback
	}
	g := &Guard{cfg: cfg, lookup: lookup}
	if !cfg.Active {
		return g, nil
	}
	if !filepath.IsAbs(cfg.Root) || !sessionField.MatchString(cfg.SessionHeader) {
		return nil, ErrInvalid
	}
	switch http.CanonicalHeaderKey(cfg.SessionHeader) {
	case "Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "X-Guard-Operator", "X-Management-Key":
		return nil, ErrInvalid
	}

	backend, err := Open(cfg)
	if err != nil {
		return nil, err
	}
	g.backend = backend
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
		var window int64
		if s.Mode == modeWarning {
			window = g.warningWindow(t.Key.Model)
		}
		return reply(t, s, window)
	}
	if !g.register(t) {
		return unavailable()
	}
	return api.RequestInterceptResponse{}
}

func (g *Guard) warningWindow(model string) (n int64) {
	n = g.cfg.WarningContextFallback
	resolved := false
	defer func() {
		if recover() != nil || !resolved {
			g.fallbackOnce.Do(func() {
				log.Print("session guard: context window unavailable; using warning fallback")
			})
		}
	}()

	if g.lookup != nil {
		window, err := g.lookup(model)
		resolved = err == nil && window > 0
		if resolved {
			return window
		}
	}
	return n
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
		before := len(p.Output)
		p.Append(data, time.Now().UTC())
		if len(p.Output) > before && (kind == "response.output_text.done" || kind == "response.refusal.done") {
			p.outputSeen = true
		}
	}
	switch kind {
	case "error", "response.failed":
		p.terminal = true
		var verified bool
		p.failure, verified = policyObject(obj, 0, streamSource)
		if audit && verified {
			p.addPublicError(&p.failure, obj)
		}
	case "response.completed", "response.done", "response.incomplete":
		p.terminal = true
	}
	return true
}

// Follow the verified code's parent; never merge an envelope or a second source.
func (t *Turn) addPublicError(f *Failure, obj map[string]any) {
	resp, _ := obj["response"].(map[string]any)
	if resp != nil {
		obj = resp
	}
	if nested, ok := obj["error"].(map[string]any); ok {
		obj = nested
	}
	privateResponse := !publicChannel(resp) || privateObject(resp)
	if privateResponse || !publicChannel(obj) || privateObject(obj) {
		t.exclude("error: private object")
		return
	}

	detail, ok := uniqueObject(f.Detail)
	if !ok {
		t.note(&t.Missing, "error: invalid detail")
		return
	}

	fields := []string{"type", "message", "param"}
	message, _ := obj["message"].(string)
	param, _ := obj["param"].(string)
	if privateErrorPair(message, param) {
		t.exclude("error: combined text")
		fields = []string{"type"}
	}
	for _, name := range fields {
		path := "error." + name
		value, seen := obj[name]
		if !seen {
			t.note(&t.Missing, path+": not observed")
			continue
		}
		if name == "param" && value == nil {
			detail[name] = nil
			continue
		}
		text, valid := value.(string)
		if !valid || t.clean(path, text, 0, false) != text {
			t.note(&t.Missing, path+": excluded")
			continue
		}
		detail[name] = text
	}

	raw, err := json.Marshal(detail)
	if err != nil {
		t.note(&t.Missing, "error: encoding failed")
		return
	}
	if len(t.Output)+len(raw) > maxOutput {
		t.Truncated = true
		t.note(&t.Missing, "error: size limit")
		return
	}
	f.Detail = raw
}

// A parameter can name a credential or carry the other half of its value.
func privateErrorPair(message, param string) bool {
	if message == "" || param == "" {
		return false
	}
	if privateField.MatchString(param) {
		return true
	}
	for _, joined := range []string{message + param, param + message} {
		if secretText.MatchString(joined) || unsafeLink(joined) {
			return true
		}
	}
	return false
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
	f, ok := p.evidence(r, g.cfg.Audit)
	if !ok {
		g.gaps.Add(1)
		return
	}
	if g.cfg.Audit && !p.outputSeen {
		p.note(&p.Missing, "output: not observed")
	}
	if err := g.backend.Observe(p.Turn, f); err != nil {
		g.storageFault()
	}
}

func (p *pendingTurn) evidence(r api.RequestCompletion, audit bool) (Failure, bool) {
	if len(r.Error) > maxFrameBytes {
		return Failure{}, false
	}
	if !p.terminal {
		obj, valid := uniqueObject([]byte(r.Error))
		if !valid {
			return Failure{}, false
		}
		f, ok := policyObject(obj, r.StatusCode, lifecycleSource)
		if ok && audit {
			p.addPublicError(&f, obj)
		}
		return f, ok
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
