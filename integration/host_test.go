package integration_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	chat           = "/v1/chat/completions"
	responses      = "/v1/responses"
	plugins        = "/v8/management/plugins"
	pluginID       = "cpa-session-guard"
	page           = "/v0/resource/plugins/" + pluginID + "/page"
	api            = "/v8/management/plugin-routes/" + pluginID + "/session-guard/api"
	jsonType       = "application/json"
	sseType        = "text/event-stream"
	primarySession = "session-synthetic-http"
	warning        = "⚠️ This session has been flagged locally. Please compact the conversation context."
	accessKey      = "synthetic-access"
	managementKey  = "synthetic-management"
	sessionHeader  = "Session_id"
	model          = "test-codex"
	system         = "synthetic-system-marker"
	promptMarker   = "synthetic-prompt-marker"
	prompt         = `  { "note": "` + promptMarker + `" }  `
	hidden         = "synthetic-hidden-marker"
	cookie         = "synthetic-cookie-marker"
	partial        = "synthetic-partial"
	normal         = "synthetic-success"
	refusalText    = "I cannot answer this."
	deltaType      = "response.output_text.delta"
	policyCode     = "content_policy_violation"
	failureMessage = "synthetic failure"
	policyError    = `{"code":"` + policyCode + `","type":"invalid_request_error","message":"` + failureMessage + `","param":"input"}`
	data           = "data: "
	frameEnd       = "\n\n"
	failed         = data + `{"type":"response.failed","response":{"id":"resp_test","status":"failed","error":` + policyError + `}}` + frameEnd
	delta          = data + `{"type":"` + deltaType + `","item_id":"msg_test","output_index":0,"content_index":0,"delta":"` + partial + `"}` + frameEnd
	completed      = data + `{"type":"response.completed","response":{"id":"resp_test","object":"response","model":"gpt-5-codex","status":"completed","output":[{"id":"msg_test","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"` + normal + `"}]}]}}` + frameEnd
)

type fixture struct {
	status int
	body   string
}

var (
	success = fixture{http.StatusOK, completed}
	policy  = fixture{http.StatusBadRequest, `{"error":` + policyError + `}`}
	early   = fixture{http.StatusOK, failed}
	late    = fixture{http.StatusOK, delta + failed}
	refusal = fixture{http.StatusOK, strings.Replace(completed, normal, refusalText, 1)}
	unknown = fixture{http.StatusBadRequest, `{"error":{"code":"unknown_code","message":"` + policyCode + `"}}`}
	// CPA logs the unflagged 429 message even in commercial mode. Give it a distinct marker.
	limited = fixture{http.StatusTooManyRequests, strings.Replace(policy.body, failureMessage, "synthetic rate limit", 1)}
)

type host struct {
	t                           *testing.T
	dir, upstream, url          string
	root, admin, viewer, digest string
	generation                  uint64
	calls                       atomic.Int64
	reply                       atomic.Value
	client                      http.Client
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newHost(t *testing.T) *host {
	h := &host{t: t, dir: t.TempDir()}
	check(t, os.Chmod(h.dir, 0700))
	h.install()
	h.client.Timeout = 5 * time.Second
	h.client.Transport = &http.Transport{}
	h.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t.Cleanup(h.client.CloseIdleConnections)
	server := httptest.NewServer(http.HandlerFunc(h.serveCodex))
	t.Cleanup(server.Close)
	h.upstream = server.URL
	return h
}

func (h *host) install() {
	t := h.t
	dir := filepath.Join(h.dir, "plugins")
	platform := filepath.Join(dir, runtime.GOOS, runtime.GOARCH)
	check(t, os.MkdirAll(platform, 0700))
	artifact, err := os.ReadFile(os.Getenv("GUARD_SO"))
	check(t, err)
	h.digest = fmt.Sprintf("%x", sha256.Sum256(artifact))
	check(t, os.WriteFile(filepath.Join(platform, pluginID+".so"), artifact, 0600))

	h.root = filepath.Join(h.dir, "session-guard")
	keys := filepath.Join(h.root, "keys")
	dataDir := filepath.Join(h.root, "data")
	check(t, os.MkdirAll(keys, 0700))
	check(t, os.Mkdir(dataDir, 0700))
	check(t, os.WriteFile(filepath.Join(dataDir, "initialize"), nil, 0600))
	freshKey := func() []byte {
		key := make([]byte, 32)
		_, err := rand.Read(key)
		check(t, err)
		return key
	}
	for _, name := range []string{"index.key", "audit.key"} {
		check(t, os.WriteFile(filepath.Join(keys, name), freshKey(), 0600))
	}
	h.admin = fmt.Sprintf("%x", freshKey())
	h.viewer = fmt.Sprintf("%x", freshKey())
	operators := fmt.Sprintf(`{"audit":true,"original":true,"operators":[{"id":"admin","admin":true,"sha256":"%x"},{"id":"reader","view":true,"sha256":"%x"}]}`, sha256.Sum256([]byte(h.admin)), sha256.Sum256([]byte(h.viewer)))
	check(t, os.WriteFile(filepath.Join(keys, "operators.json"), []byte(operators), 0600))
}

func (h *host) serveCodex(w http.ResponseWriter, r *http.Request) {
	h.calls.Add(1)
	if r.Method != http.MethodPost || r.URL.Path != "/responses" {
		h.t.Errorf("unexpected Codex request: %s %s", r.Method, r.URL.Path)
	}
	f := h.reply.Load().(fixture)
	if f.status == http.StatusOK {
		w.Header().Set("Content-Type", sseType)
	} else {
		w.Header().Set("Content-Type", jsonType)
	}
	w.WriteHeader(f.status)
	for frame := range strings.SplitAfterSeq(f.body, frameEnd) {
		if _, err := io.WriteString(w, frame); err != nil {
			h.t.Error(err)
			return
		}
		w.(http.Flusher).Flush()
		if frame == delta {
			// Give CPA time to publish the first frame before the terminal error.
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// Default CPA error logs include request bodies even when request-log is off.
const config = `config-version: 8
server:
  commercial-mode: true
  host: 127.0.0.1
  port: %d
management:
  secret-key: %q
  disable-control-panel: true
  disable-auto-update-panel: true
access:
  api-keys: [%q]
oauth:
  auth-dir: %q
routing:
  retry:
    request-retry: 0
    max-retry-interval: 0
  cooldown:
    disable-cooling: true
requests:
  streaming:
    keepalive-seconds: 10
    send-keepalive-before-ft: true
    bootstrap-retries: 0
api-keys:
  codex:
    - name: test
      base-url: %q
      keys:
        - api-key: synthetic-upstream
      models:
        - name: gpt-5-codex
          alias: %q
        - name: gpt-5-codex
          alias: other-model
plugins:
  enabled: true
  dir: %q
  configs:
    cpa-session-guard:
      enabled: %t
      active: true
      audit: true
      session_header: %q
`

func (h *host) start(enabled bool) func() {
	t := h.t
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	h.url = "http://" + listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port
	check(t, listener.Close())
	cfg := fmt.Sprintf(config, port, managementKey, accessKey, filepath.Join(h.dir, "auth"), h.upstream, model, filepath.Join(h.dir, "plugins"), enabled, sessionHeader)
	path := filepath.Join(h.dir, "config.yaml")
	check(t, os.WriteFile(path, []byte(cfg), 0600))
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, os.Getenv("CPA_BIN"), "--local-model", "--config", path)
	cmd.Dir = h.dir
	cmd.Env = []string{"HOME=" + h.dir, "TMPDIR=" + h.dir, "CPA_SESSION_GUARD_ROOT=" + h.root}
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 5 * time.Second
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() {
		cancel()
		err := cmd.Wait()
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("CPA shutdown: %v", err)
		}
		if !strings.Contains(logs.String(), "Version: v8.1.39,") {
			t.Error("expected CPA v8.1.39")
		}
		h.checkLogs(logs.Bytes())
	})
	t.Cleanup(stop)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		conn, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
		if err == nil {
			check(t, conn.Close())
			return stop
		}
	}
	t.Fatal("CPA did not listen")
	return nil
}

func (h *host) checkPrivate(data []byte, source string) {
	h.t.Helper()
	markers := []string{promptMarker, system, primarySession, hidden, cookie, failureMessage, accessKey, managementKey, h.admin, h.viewer, partial}
	for _, marker := range markers {
		if bytes.Contains(data, []byte(marker)) {
			h.t.Errorf("plaintext test data in %s", source)
		}
	}
}

func (h *host) checkDatabase() {
	for _, suffix := range []string{"", "-wal", "-shm"} {
		path := filepath.Join(h.root, "data", "session-guard.db"+suffix)
		info, err := os.Stat(path)
		check(h.t, err)
		if info.Mode() != 0600 {
			h.t.Fatalf("wrong permissions: %s %v", path, info.Mode())
		}
		b, err := os.ReadFile(path)
		check(h.t, err)
		h.checkPrivate(b, path)
	}
}

func (h *host) checkLogs(console []byte) {
	checkText := func(b []byte) {
		h.checkPrivate(b, "logs")
		if bytes.Contains(b, []byte(warning)) {
			h.t.Error("warning in logs")
		}
	}
	checkText(console)
	check(h.t, filepath.WalkDir(h.dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".log" {
			return err
		}
		b, err := os.ReadFile(path)
		checkText(b)
		return err
	}))
	if h.t.Failed() {
		for line := range strings.Lines(string(console)) {
			if strings.Contains(line, "pluginhost:") {
				h.t.Log(strings.TrimSpace(line))
			}
		}
	}
}

type result struct {
	status     int
	kind, body string
}

func (h *host) request(path, key, body string, headers map[string]string) result {
	h.t.Helper()
	method := http.MethodGet
	if body != "" {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(h.t.Context(), method, h.url+path, strings.NewReader(body))
	check(h.t, err)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if body != "" {
		req.Header.Set("Content-Type", jsonType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := h.client.Do(req)
	check(h.t, err)
	b, err := io.ReadAll(res.Body)
	check(h.t, res.Body.Close())
	check(h.t, err)
	return result{res.StatusCode, res.Header.Get("Content-Type"), string(b)}
}

type turn struct {
	path, session, model, system string
	stream                       bool
}

func (h *host) send(q turn, f fixture, wantCalls int64) result {
	h.t.Helper()
	template := `{"model":%q,"stream":%t,"instructions":%q,"input":%q,"reasoning":{"summary":"` + hidden + `"}}`
	if q.path == chat {
		template = `{"model":%q,"stream":%t,"messages":[{"role":"system","content":%q},{"role":"user","content":%q}]}`
	}
	body := fmt.Sprintf(template, q.model, q.stream, q.system, prompt)
	h.reply.Store(f)
	start := h.calls.Load()
	res := h.request(q.path, accessKey, body, map[string]string{sessionHeader: q.session, "Cookie": "test=" + cookie})
	if got := h.calls.Load() - start; got != wantCalls {
		h.t.Errorf("%s: got %d upstream calls, want %d; HTTP %d", q.path, got, wantCalls, res.status)
	}
	return res
}

func (r result) expect(t *testing.T, status int, kind string, markers ...string) string {
	t.Helper()
	if r.status != status || !strings.HasPrefix(r.kind, kind) {
		t.Fatalf("got HTTP %d %q, want %d %q", r.status, r.kind, status, kind)
	}
	if kind == jsonType && !json.Valid([]byte(r.body)) {
		t.Fatal("invalid JSON response")
	}
	for _, marker := range markers {
		if !strings.Contains(r.body, marker) {
			t.Fatalf("HTTP %d missing %q", status, marker)
		}
	}
	return r.body
}

type plugin struct {
	ID                         string
	Registered, Enabled, Fused bool
	Effective                  bool   `json:"effective_enabled"`
	Generation                 uint64 `json:"runtime_generation"`
	Digest                     string `json:"artifact_sha256"`
	Menus                      []struct{ Menu, Path string }
	Metadata                   struct{ Name, Version string }
}

func (h *host) inspect(enabled bool) uint64 {
	t := h.t
	body := h.request(plugins, managementKey, "", nil).expect(t, http.StatusOK, jsonType)
	var list struct{ Plugins []plugin }
	check(t, json.Unmarshal([]byte(body), &list))
	if len(list.Plugins) != 1 || list.Plugins[0].ID != pluginID {
		t.Fatal("plugin discovery failed")
	}
	p := list.Plugins[0]
	if p.Enabled != enabled || p.Effective != enabled || p.Fused {
		t.Fatalf("unexpected plugin status: %+v", p)
	}
	if !enabled {
		return 0
	}
	if !p.Registered || p.Generation == 0 || p.Digest != h.digest {
		t.Fatalf("wrong runtime identity: %+v", p)
	}
	if p.Metadata.Name != pluginID || p.Metadata.Version == "" {
		t.Fatalf("wrong metadata: %+v", p.Metadata)
	}
	if len(p.Menus) != 1 || p.Menus[0].Menu != "Session Guard" || p.Menus[0].Path != page {
		t.Fatalf("wrong menu: %+v", p.Menus)
	}
	return p.Generation
}

func (h *host) adminCall(operator, body string) result {
	return h.request(api, managementKey, body, map[string]string{
		"X-Guard-Operator":        operator,
		"X-CPA-Plugin-Generation": strconv.FormatUint(h.generation, 10),
		"X-CPA-Plugin-SHA256":     h.digest,
	})
}

func (h *host) checkManagement() {
	t := h.t
	h.request(plugins, "", "", nil).expect(t, http.StatusUnauthorized, jsonType)
	h.request(page, "", "", nil).expect(t, http.StatusOK, "text/html", "Session Guard")
	const read = `{"op":"read"}`
	h.request(api, managementKey, read, nil).expect(t, http.StatusBadRequest, jsonType, "missing_plugin_generation")
	h.generation++
	h.adminCall(h.admin, read).expect(t, http.StatusConflict, jsonType, "plugin_generation_mismatch")
	h.generation--
	h.adminCall("", read).expect(t, http.StatusForbidden, jsonType)
	h.adminCall(h.viewer, read).expect(t, http.StatusForbidden, jsonType)
	h.adminCall(h.admin, read).expect(t, http.StatusOK, jsonType, `"mode":"warning"`)
}

type event struct {
	Version                             int64 `json:"version_id"`
	Action, Reason, Model, Code, Source string
}

func (h *host) events(session string) []event {
	t := h.t
	query := fmt.Sprintf(`{"op":"list","filter":{"session":%q}}`, session)
	body := h.adminCall(h.viewer, query).expect(t, http.StatusOK, jsonType)
	h.checkPrivate([]byte(body), "metadata")
	if strings.Contains(body, session) {
		t.Fatal("plaintext in metadata")
	}
	var list struct{ Events []event }
	check(t, json.Unmarshal([]byte(body), &list))
	return list.Events
}

func (h *host) waitFlag(q turn) int64 {
	t := h.t
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		rows := h.events(q.session)
		if len(rows) == 0 {
			continue
		}
		e := rows[0]
		first := e.Action == "preserve_error" && e.Reason == "flag"
		if len(rows) != 1 || !first || e.Version <= 0 {
			t.Fatalf("unexpected first event: %+v", rows)
		}
		if e.Code != policyCode || e.Model != q.model || e.Source != "lifecycle" {
			t.Fatalf("unexpected failure evidence: %+v", e)
		}
		t.Logf("%s: %s %s via %s", q.session, e.Reason, e.Code, e.Source)
		return e.Version
	}
	t.Fatalf("timed out waiting for flag: %s", q.session)
	return 0
}

func (h *host) viewOriginal(q turn, version int64) string {
	t := h.t
	view := fmt.Sprintf(`{"op":"view","version_id":%d}`, version)
	denied := h.adminCall(h.admin, view).expect(t, http.StatusForbidden, jsonType)
	h.checkPrivate([]byte(denied), "denied view")
	body := h.adminCall(h.viewer, view).expect(t, http.StatusOK, jsonType)
	for _, marker := range []string{accessKey, cookie, hidden} {
		if strings.Contains(body, marker) {
			t.Fatal("authentication or hidden data in decrypted snapshot")
		}
	}

	type message struct{ Role, Content string }
	var s struct {
		Session string `json:"business_session_id"`
		Mode    string `json:"capture_mode"`
		Request struct {
			Instructions, Input string
			Messages            []message
		}
		Failure struct {
			Code   string
			Detail struct{ Field, Type, Message, Param string }
		}
	}
	check(t, json.Unmarshal([]byte(body), &s))
	if s.Mode != "original" || s.Session != q.session {
		t.Fatal("wrong capture mode or business session")
	}
	if q.path == chat {
		if !slices.Equal(s.Request.Messages, []message{{"system", q.system}, {"user", prompt}}) {
			t.Fatal("Chat messages changed")
		}
	} else if s.Request.Instructions != q.system || s.Request.Input != prompt {
		t.Fatal("Responses instructions or input changed")
	}
	d := s.Failure.Detail
	if s.Failure.Code != policyCode || d.Field != "error.code" {
		t.Fatal("missing policy evidence")
	}
	if d.Type != "invalid_request_error" || d.Message != failureMessage || d.Param != "input" {
		t.Fatal("public error details changed")
	}
	return body
}

func checkDelta(t *testing.T, snapshot string) {
	var s struct {
		Output   []struct{ Type string }
		Missing  []string `json:"missing_fields"`
		Complete bool     `json:"complete_for_received"`
	}
	check(t, json.Unmarshal([]byte(snapshot), &s))
	if len(s.Output) == 0 || s.Output[0].Type != deltaType {
		t.Fatalf("missing delta event; gaps: %v", s.Missing)
	}
	if s.Complete || !slices.Contains(s.Missing, "output: unreviewable deltas") {
		t.Fatal("missing delta gap not disclosed")
	}
	if strings.Contains(snapshot, partial) {
		t.Fatal("raw delta retained")
	}
}

func (h *host) checkWarnings() {
	t := h.t
	for _, path := range []string{chat, responses} {
		q := turn{path, primarySession, model, system, false}
		h.send(q, success, 0).expect(t, http.StatusOK, jsonType, warning, `"role":"assistant"`)
		q.stream = true
		r := h.send(q, success, 0)
		if path == chat {
			r.expect(t, http.StatusOK, sseType, warning, `"finish_reason":"stop"`)
			if !strings.HasSuffix(r.body, "data: [DONE]"+frameEnd) {
				t.Fatal("missing Chat terminator")
			}
			continue
		}
		r.expect(t, http.StatusOK, sseType, warning, deltaType)
		frames := strings.Split(strings.TrimSuffix(r.body, frameEnd), frameEnd)
		if !strings.Contains(frames[len(frames)-1], `"type":"response.completed"`) {
			t.Fatal("missing Responses terminator")
		}
	}
}

func (h *host) setBlock() {
	t := h.t
	settings := h.adminCall(h.admin, `{"op":"read"}`).expect(t, http.StatusOK, jsonType, `"mode":"warning"`)
	change := strings.Replace(settings, `"mode":"warning"`, `"mode":"block"`, 1)
	preview := h.adminCall(h.admin, `{"op":"preview","preview":`+change+`}`).expect(t, http.StatusOK, jsonType, `"mode":"block"`)
	h.adminCall(h.admin, `{"op":"save","preview":`+preview+`,"confirm":true}`).expect(t, http.StatusOK, jsonType, `"mode":"block"`)
}

func (h *host) checkBlocks() {
	for _, path := range []string{chat, responses} {
		for _, stream := range []bool{false, true} {
			q := turn{path, primarySession, model, system, stream}
			h.send(q, success, 0).expect(h.t, http.StatusBadRequest, jsonType, `"code":"session_flagged"`)
		}
	}
}

func (h *host) checkPasses() {
	t := h.t
	for _, q := range []turn{
		{responses, "other-session", model, system, false},
		{responses, primarySession, "other-model", system, false},
		{responses, primarySession, model, system + " ", false},
	} {
		h.send(q, success, 1).expect(t, http.StatusOK, jsonType, normal)
	}

	for _, c := range []struct {
		session, marker string
		reply           fixture
	}{
		{"refusal-session", refusalText, refusal},
		{"unknown-session", "unknown_code", unknown},
		{"limited-session", policyCode, limited},
	} {
		q := turn{responses, c.session, model, system, false}
		h.send(q, c.reply, 1).expect(t, c.reply.status, jsonType, c.marker)
		if len(h.events(q.session)) != 0 {
			t.Fatalf("unexpected flag for %s", q.session)
		}
		h.send(q, success, 1).expect(t, http.StatusOK, jsonType, normal)
	}
}

func TestCPA8139(t *testing.T) {
	bin, so := os.Getenv("CPA_BIN"), os.Getenv("GUARD_SO")
	if bin == "" && so == "" {
		t.Skip("set CPA_BIN and GUARD_SO in an isolated network namespace")
	}
	if !filepath.IsAbs(bin) || !filepath.IsAbs(so) {
		t.Fatal("CPA_BIN and GUARD_SO must be absolute paths")
	}
	// CPA refreshes provider versions even with --local-model.
	interfaces, err := net.Interfaces()
	check(t, err)
	for _, nic := range interfaces {
		if nic.Flags&net.FlagUp != 0 && nic.Flags&net.FlagLoopback == 0 {
			t.Fatal("require loopback only (docker --network none)")
		}
	}

	h := newHost(t)
	stop := h.start(true)
	h.generation = h.inspect(true)
	h.checkManagement()

	q := turn{responses, primarySession, model, system, false}
	h.send(q, success, 1).expect(t, http.StatusOK, jsonType, normal)
	h.send(q, policy, 1).expect(t, http.StatusBadRequest, jsonType, policyCode)
	version := h.waitFlag(q)
	original := h.viewOriginal(q, version)
	h.checkWarnings()

	before := turn{chat, "sse-before", model, system, true}
	h.send(before, early, 1).expect(t, http.StatusBadRequest, jsonType, policyCode)
	h.viewOriginal(before, h.waitFlag(before))
	h.send(before, success, 0).expect(t, http.StatusOK, sseType, warning)

	mid := turn{responses, "sse-mid", model, system, true}
	h.send(mid, late, 1).expect(t, http.StatusOK, sseType, partial, "event: error", policyCode)
	checkDelta(t, h.viewOriginal(mid, h.waitFlag(mid)))
	h.send(mid, success, 0).expect(t, http.StatusOK, sseType, warning)

	h.setBlock()
	h.checkBlocks()
	h.checkPasses()
	if h.inspect(true) != h.generation {
		t.Fatal("unexpected plugin reload")
	}
	h.checkDatabase()
	stop()

	stop = h.start(true)
	h.generation = h.inspect(true)
	h.checkBlocks()
	if h.viewOriginal(q, version) != original {
		t.Fatal("original snapshot changed after CPA restart")
	}
	h.checkDatabase()
	stop()

	stop = h.start(false)
	h.inspect(false)
	h.send(q, success, 1).expect(t, http.StatusOK, jsonType, normal)
	stop()
}
