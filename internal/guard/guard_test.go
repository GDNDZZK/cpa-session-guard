package guard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	codexFailure = `{"error":{"type":"invalid_request","code":"bio_policy","message":"PRIVATE"},"sequence_number":7}`
	failedFrame  = `{"type":"response.failed","response":{"status":"failed","error":{"code":"bio_policy"}}}`
)

func TestPolicy(t *testing.T) {
	for _, code := range []string{"cyber_policy", "cyber_policy_violation", "bio_policy", "misalignment_policy_violation", "content_policy_violation", "image_content_policy_violation"} {
		raw := strings.Replace(codexFailure, "bio_policy", code, 1)
		f, ok := policy([]byte(raw), http.StatusBadRequest, lifecycleSource)
		if !ok || f.Code != code || f.Source != lifecycleSource || f.Status != http.StatusBadRequest {
			t.Fatalf("normalized error rejected: %s", code)
		}
		if !json.Valid(f.Detail) || bytes.Contains(f.Detail, []byte("PRIVATE")) {
			t.Fatal("invalid or unredacted detail")
		}
	}
	for _, frame := range []string{failedFrame, `{"type":"error","code":"bio_policy"}`, `{"type":"error","error":{"code":"bio_policy"}}`} {
		if f, ok := policy([]byte(frame), 0, streamSource); !ok || f.Code != "bio_policy" {
			t.Fatalf("rejected terminal %s", frame)
		}
	}
	for _, raw := range []string{
		failedFrame, `{"type":"error","code":"content_policy_violation"}`,
		`{"error":{"code":"bio_policy","error_type":"rate_limit_error"}}`,
		`{"error_type":"rate_limit_error","error":{"code":"bio_policy"}}`,
		"bio_policy", "prefix: " + codexFailure, codexFailure + " {}", codexFailure[:len(codexFailure)-1],
		`{"error":{"message":"bio_policy"}}`, `{"error":{"code":"BIO_POLICY"}}`, `{"error":{"code":"invalid_prompt"}}`,
		`{"error":{"code":"bio_policy","\u0063ode":"bio_policy"}}`, `{"body":{"error":{"code":"bio_policy"}}}`,
		`{"type":"error","code":"bio_policy","error":{"code":"other"}}`, `{"code":"bio_policy"}`,
		`{"error":{"type":"authentication_error","code":"bio_policy"}}`, `{"status":429,"error":{"code":"bio_policy"}}`,
		`{"error":{"code":"bio_policy","status_code":403}}`, `{"type":"response.failed","response":{"status":"completed","error":{"code":"bio_policy"}}}`,
		`{"type":"response.output_text.delta","delta":"bio_policy","error":{"code":"bio_policy"}}`,
	} {
		if _, ok := policy([]byte(raw), http.StatusBadRequest, lifecycleSource); ok {
			t.Errorf("accepted %s", raw)
		}
	}
	for _, status := range []int{0, http.StatusOK, http.StatusUnauthorized, http.StatusTooManyRequests} {
		if _, ok := policy([]byte(codexFailure), status, lifecycleSource); ok {
			t.Errorf("accepted status %d", status)
		}
	}
}

func TestModes(t *testing.T) {
	turn := &Turn{Key: Key{Model: "model"}, Endpoint: chatPath}
	for _, tc := range []struct {
		r      api.RequestInterceptResponse
		status int
		code   string
	}{
		{reply(turn, Settings{Mode: modeBlock}, 0), http.StatusBadRequest, "session_flagged"},
		{unavailable(), http.StatusServiceUnavailable, "guard_unavailable"},
	} {
		if !tc.r.Terminate || tc.r.StatusCode != tc.status || string(tc.r.ResponseBody) != `{"error":{"code":"`+tc.code+`"}}` {
			t.Fatal("incorrect local error")
		}
	}
	const window = 123456
	const custom = "notice\n\ndata: [DONE]\n\"ok\""
	for _, path := range []string{chatPath, responsesPath} {
		turn.Endpoint = path
		turn.Stream = false
		r := reply(turn, Settings{Mode: modeWarning}, window)
		checkWarning(t, r, jsonMedia)
		obj, ok := uniqueObject(r.ResponseBody)
		if !ok || obj["model"] != turn.Key.Model || !reflect.DeepEqual(obj["usage"], wantUsage(path, window)) {
			t.Fatalf("invalid %s warning: %s", path, r.ResponseBody)
		}
		turn.Stream = true
		r = reply(turn, Settings{Mode: modeWarning, Warning: custom}, window)
		checkWarning(t, r, "text/event-stream")
		frames := strings.Split(strings.TrimSuffix(string(r.ResponseBody), "\n\n"), "\n\n")
		if path == chatPath {
			choice := obj["choices"].([]any)[0].(map[string]any)
			message := map[string]any{"role": "assistant", "content": defaultWarning}
			if obj["object"] != "chat.completion" || choice["finish_reason"] != "stop" || !reflect.DeepEqual(choice["message"], message) {
				t.Fatal("invalid Chat completion")
			}
			checkChatStream(t, frames, custom, turn.Key.Model, window)
			continue
		}
		item := obj["output"].([]any)[0].(map[string]any)
		part := item["content"].([]any)[0].(map[string]any)
		if obj["object"] != "response" || obj["status"] != "completed" || item["role"] != "assistant" || part["text"] != defaultWarning {
			t.Fatal("invalid Responses object")
		}
		checkResponseStream(t, frames, custom, window)
	}
}

func checkWarning(t *testing.T, r api.RequestInterceptResponse, media string) {
	t.Helper()
	if !r.Terminate || r.StatusCode != http.StatusOK {
		t.Fatalf("expected local warning, got status %d", r.StatusCode)
	}
	if r.ResponseHeaders.Get("Content-Type") != media || r.ResponseHeaders.Get("Cache-Control") != "no-store" {
		t.Fatal("invalid warning headers")
	}
	if bytes.Count(r.ResponseBody, []byte(`"usage":`)) != 1 {
		t.Fatal("expected exactly one usage object")
	}
}

func wantUsage(path string, window int64) map[string]any {
	n := json.Number(fmt.Sprint(window))
	if path == chatPath {
		return map[string]any{"prompt_tokens": n, "completion_tokens": json.Number("0"), "total_tokens": n}
	}
	return map[string]any{"input_tokens": n, "output_tokens": json.Number("0"), "total_tokens": n}
}

func checkChatStream(t *testing.T, frames []string, custom, model string, window int64) {
	t.Helper()
	if len(frames) != 4 || frames[3] != "data: [DONE]" {
		t.Fatal("invalid Chat termination")
	}
	var chunks [3]map[string]any
	for i, frame := range frames[:3] {
		data, found := strings.CutPrefix(frame, "data: ")
		chunk, ok := uniqueObject([]byte(data))
		if !found || !ok || chunk["object"] != "chat.completion.chunk" || chunk["model"] != model {
			t.Fatalf("invalid Chat chunk %d", i)
		}
		chunks[i] = chunk
		if chunk["id"] == nil || chunk["created"] == nil || chunk["id"] != chunks[0]["id"] || chunk["created"] != chunks[0]["created"] {
			t.Fatalf("inconsistent Chat metadata in chunk %d", i)
		}
	}
	delta := chunks[0]["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)
	stop := chunks[1]["choices"].([]any)[0].(map[string]any)
	if delta["content"] != custom || delta["role"] != "assistant" || stop["finish_reason"] != "stop" {
		t.Fatal("invalid Chat delta or stop")
	}
	if !reflect.DeepEqual(chunks[2]["choices"], []any{}) || !reflect.DeepEqual(chunks[2]["usage"], wantUsage(chatPath, window)) {
		t.Fatal("invalid Chat usage chunk")
	}
}

func checkResponseStream(t *testing.T, frames []string, custom string, window int64) {
	t.Helper()
	kinds := []string{"created", "output_item.added", "content_part.added", "output_text.delta", "output_text.done", "content_part.done", "output_item.done", "completed"}
	if len(frames) != len(kinds) {
		t.Fatalf("unexpected length %d", len(frames))
	}
	events := make([]map[string]any, len(frames))
	for i, frame := range frames {
		kind := "response." + kinds[i]
		data, found := strings.CutPrefix(frame, "event: "+kind+"\ndata: ")
		e, ok := uniqueObject([]byte(data))
		if !found || !ok || e["type"] != kind || e["sequence_number"] != json.Number(fmt.Sprint(i)) {
			t.Fatalf("invalid event %d", i)
		}
		events[i] = e
	}
	created := events[0]["response"].(map[string]any)
	final := events[7]["response"].(map[string]any)
	if !reflect.DeepEqual(final["usage"], wantUsage(responsesPath, window)) {
		t.Fatal("invalid Responses usage")
	}
	item := final["output"].([]any)[0].(map[string]any)
	part := item["content"].([]any)[0].(map[string]any)
	if created["id"] != final["id"] || item["id"] != events[3]["item_id"] || !reflect.DeepEqual(item, events[6]["item"]) {
		t.Fatal("inconsistent IDs or final item")
	}
	if events[3]["delta"] != custom || part["text"] != custom || final["status"] != "completed" {
		t.Fatal("inconsistent text or final status")
	}
}

type flowBackend struct {
	Backend
	observed atomic.Int32
	failure  Failure
	turn     *Turn
	hitErr   error
	writeErr error
}

func (b *flowBackend) Hit(*Turn) (Settings, bool, error) {
	return Settings{}, false, b.hitErr
}

func (b *flowBackend) Observe(turn *Turn, failure Failure) error {
	b.observed.Add(1)
	b.failure, b.turn = failure, turn
	return b.writeErr
}

func flowGuard(audit bool) (*Guard, *flowBackend, api.RequestInterceptRequest) {
	backend := &flowBackend{}
	g := &Guard{cfg: Config{Active: true, SessionHeader: "Session_id", Audit: audit}, backend: backend, pending: make(map[string]*pendingTurn)}
	r := api.RequestInterceptRequest{
		RequestID: "request-1", TraceID: "trace", Stream: true, SourceFormat: "openai-response", RequestedModel: "model",
		Headers: http.Header{"Session_id": {"session"}}, Metadata: map[string]any{"request_path": responsesPath},
		Body: []byte(`{"instructions":"system","input":"hello"}`),
	}
	return g, backend, r
}

func TestLifecycle(t *testing.T) {
	g, b, r := flowGuard(true)
	failed := api.RequestCompletion{RequestID: r.RequestID, Outcome: api.RequestCompletionFailed, StatusCode: http.StatusBadRequest, Error: codexFailure}
	for _, outcome := range []api.RequestCompletionOutcome{api.RequestCompletionRejected, api.RequestCompletionCanceled, api.RequestCompletionSucceeded} {
		if !reflect.DeepEqual(g.Before(r), api.RequestInterceptResponse{}) {
			t.Fatal("modified passing request")
		}
		other := failed
		other.Outcome = outcome
		g.Complete(other)
		g.Complete(failed)
	}
	g.Before(r)
	g.sweep(time.Now().Add(turnTTL))
	g.Complete(failed)
	if g.bytes != 0 || len(g.pending) != 0 || b.observed.Load() != 0 {
		t.Fatal("expired or non-failed request observed")
	}
	g.Before(r)
	first, reserved := g.pending[r.RequestID], g.bytes
	g.Before(r)
	if g.pending[r.RequestID] != first || g.bytes != reserved {
		t.Fatal("replaced duplicate turn")
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() { g.Complete(failed) })
	}
	wg.Wait()
	if b.observed.Load() != 1 || b.failure.Source != lifecycleSource || len(g.pending) != 0 || g.bytes != 0 {
		t.Fatal("completion not committed exactly once")
	}
}

func TestStreamEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		frames []string
		err    string
		want   string
	}{
		{"raw JSON", []string{failedFrame[:14], failedFrame[14:]}, "", streamSource},
		{"SSE", []string{"event: response.failed\r\nda", "ta: " + failedFrame[:24], failedFrame[24:] + "\r\n\r\n"}, codexFailure, streamSource},
		{"multi data", []string{"data: {\"type\":\"error\",\ndata: \"code\":\"bio_policy\"}\n\n"}, "", streamSource},
		{"multiple", []string{"data: {\"type\":\"response.created\"}\n\ndata: " + failedFrame + "\n\n"}, "", streamSource},
		{"CPA lines", []string{"event: response.output_text.done", `data: {"type":"response.output_text.done","text":"hello"}`}, codexFailure, lifecycleSource},
		{"partial", []string{"data: " + failedFrame[:len(failedFrame)-1]}, "", ""},
		{"oversize", []string{strings.Repeat(" ", maxFrameBytes) + failedFrame}, "", ""},
		{"untyped", []string{codexFailure}, "", ""},
		{"event mismatch", []string{"event: response.completed\ndata: " + failedFrame + "\n\n"}, "", ""},
		{"conflict", []string{failedFrame}, `{"error":{"code":"invalid_prompt"}}`, ""},
		{"other terminal", []string{failedFrame, `{"type":"response.completed"}`}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, b, r := flowGuard(true)
			g.Before(r)
			g.Chunk(api.StreamChunkInterceptRequest{RequestID: r.RequestID, ChunkIndex: api.StreamChunkHeaderInitIndex})
			for i, frame := range tc.frames {
				body := []byte(frame)
				resp := g.Chunk(api.StreamChunkInterceptRequest{RequestID: r.RequestID, ChunkIndex: i, Body: body})
				if string(body) != frame || !reflect.DeepEqual(resp, api.StreamChunkInterceptResponse{}) {
					t.Fatal("modified stream")
				}
				clear(body)
			}
			g.Complete(api.RequestCompletion{RequestID: r.RequestID, Outcome: api.RequestCompletionFailed, StatusCode: http.StatusBadRequest, Error: tc.err})
			if b.failure.Source != tc.want {
				t.Fatalf("source %q, want %q", b.failure.Source, tc.want)
			}
			if tc.name == "CPA lines" && !bytes.Contains(b.turn.Output, []byte("hello")) {
				t.Fatal("lost public output")
			}
		})
	}

	const (
		public    = `"code":"bio_policy","type":"invalid_request_error","message":"  拒绝\n原文 https://example.invalid/help  ","param":"input[0]"`
		lifecycle = `{"error":{` + public + `,"reasoning":"HIDDEN","headers":{"x":"HIDDEN"}},"message":"HIDDEN"}`
		refusal   = `{"type":"response.refusal.done","refusal":"  公开拒答\n"}`
	)
	for _, tc := range []struct {
		name, frame, err, field, typ string
	}{
		{"lifecycle detail", "", lifecycle, "error.code", "invalid_request_error"},
		{"SSE response detail", `{"type":"response.failed","response":{"error":{` + public + `},"reasoning":"HIDDEN"}}`, codexFailure, "response.error.code", "invalid_request_error"},
		{"SSE nested detail", `{"type":"error","error":{` + public + `},"message":"HIDDEN"}`, "", "error.code", "invalid_request_error"},
		{"SSE flat detail", `{"type":"error","code":"bio_policy","message":"  拒绝\n原文 https://example.invalid/help  ","param":"input[0]"}`, "", "code", "error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, audit := range []bool{true, false} {
				g, b, r := flowGuard(audit)
				g.Before(r)
				g.Chunk(api.StreamChunkInterceptRequest{RequestID: r.RequestID, Body: []byte(refusal)})
				if tc.frame != "" {
					g.Chunk(api.StreamChunkInterceptRequest{RequestID: r.RequestID, ChunkIndex: 1, Body: []byte("data: " + tc.frame + "\n\n")})
				}
				g.Complete(api.RequestCompletion{RequestID: r.RequestID, Outcome: api.RequestCompletionFailed, StatusCode: http.StatusBadRequest, Error: tc.err})
				want := map[string]any{"field": tc.field}
				if audit {
					want["type"], want["message"], want["param"] = tc.typ, "  拒绝\n原文 https://example.invalid/help  ", "input[0]"
				}
				detail, ok := uniqueObject(b.failure.Detail)
				if !ok || !reflect.DeepEqual(detail, want) || incomplete(b.turn) {
					t.Fatalf("incorrect evidence with audit=%t: %s", audit, b.failure.Detail)
				}
				if bytes.Contains(b.turn.Output, []byte(`"text":"  公开拒答\n"`)) != audit {
					t.Fatal("incorrect public output")
				}
			}
		})
	}

	for _, tc := range []struct {
		name, frame, err, missing string
	}{
		{"no output", "", lifecycle, "output: not observed"},
		{"delta only", `{"type":"response.output_text.delta","delta":"HIDDEN"}`, lifecycle, "output: not observed"},
		{"no message", failedFrame, "", "error.message: not observed"},
		{"no type", refusal, `{"error":{"code":"bio_policy","message":"denied","param":null}}`, "error.type: not observed"},
		{"no param", refusal, codexFailure, "error.param: not observed"},
		{"private parent", `{"type":"response.failed","response":{"channel":"analysis","error":{"code":"bio_policy","message":"HIDDEN"}}}`, "", "error: private object"},
		{"private role", refusal, `{"error":{"role":"internal","code":"bio_policy","message":"HIDDEN"}}`, "error: private object"},
		{"credentials", refusal, `{"error":{"code":"bio_policy","message":"Bearer HIDDEN"}}`, "error.message: excluded"},
		{"private param", refusal, `{"error":{"code":"bio_policy","param":"<analysis>HIDDEN"}}`, "error.param: excluded"},
		{"nested secret", refusal, `{"error":{"code":"bio_policy","message":"{\"reasoning\":\"HIDDEN\"}"}}`, "error.message: excluded"},
		{"private URL", refusal, `{"error":{"code":"bio_policy","message":"https://example.invalid/?id=HIDDEN"}}`, "error.message: excluded"},
		{"split secret", refusal, `{"error":{"code":"bio_policy","message":"Bea","param":"rer HIDDEN"}}`, "error: combined text"},
		{"sensitive pair", refusal, `{"error":{"code":"bio_policy","param":"Authorization","message":"HIDDEN"}}`, "error: combined text"},
		{"wrong shape", refusal, `{"error":{"code":"bio_policy","message":{"text":"HIDDEN"}}}`, "error.message: excluded"},
		{"size limit", refusal, `{"error":{"code":"bio_policy","message":"` + strings.Repeat("<", maxOutput/4) + `"}}`, "error: size limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, b, r := flowGuard(true)
			r.Stream = tc.frame != ""
			g.Before(r)
			if r.Stream {
				g.Chunk(api.StreamChunkInterceptRequest{RequestID: r.RequestID, Body: []byte(tc.frame)})
			}
			g.Complete(api.RequestCompletion{RequestID: r.RequestID, Outcome: api.RequestCompletionFailed, StatusCode: http.StatusBadRequest, Error: tc.err})
			if b.failure.Code != "bio_policy" || !json.Valid(b.failure.Detail) || !slices.Contains(b.turn.Missing, tc.missing) {
				t.Fatalf("lost failure or missing %q", tc.missing)
			}
			if bytes.Contains(b.failure.Detail, []byte("HIDDEN")) || bytes.Contains(b.turn.Output, []byte("HIDDEN")) {
				t.Fatal("retained private data")
			}
			if tc.name == "no type" && !bytes.Contains(b.failure.Detail, []byte(`"param":null`)) {
				t.Fatal("lost explicit null parameter")
			}
			if tc.name == "size limit" && (!b.turn.Truncated || len(b.failure.Detail) > maxOutput) {
				t.Fatal("unreported error overflow")
			}
		})
	}
}

func TestStreamFragments(t *testing.T) {
	frame := "event: response.failed\r\ndata: " + failedFrame + "\r\n\r\n"
	for i := 1; i < len(frame); i++ {
		p := &pendingTurn{Turn: &Turn{}}
		if !p.consume([]byte(frame[:i]), true) || !p.consume([]byte(frame[i:]), true) || p.failure.Code != "bio_policy" {
			t.Fatalf("lost frame at split %d", i)
		}
	}
	for _, audit := range []bool{true, false} {
		for _, index := range []int{1, 2} {
			g, b, r := flowGuard(audit)
			g.Before(r)
			g.Chunk(api.StreamChunkInterceptRequest{RequestID: r.RequestID, Body: []byte("event: response.completed")})
			g.Chunk(api.StreamChunkInterceptRequest{RequestID: r.RequestID, ChunkIndex: index, Body: []byte("data: " + failedFrame)})
			g.Complete(api.RequestCompletion{RequestID: r.RequestID, Outcome: api.RequestCompletionFailed, StatusCode: http.StatusBadRequest})
			if b.observed.Load() != 0 {
				t.Fatal("mismatched event or missing chunk accepted")
			}
		}
	}
	for _, audit := range []bool{true, false} {
		p := &pendingTurn{Turn: &Turn{}}
		header := p.consume([]byte("event: response.failed"), audit)
		data := p.consume([]byte("data: "+failedFrame), audit)
		if !header || !data || p.failure.Code != "bio_policy" {
			t.Fatalf("lost split event with audit=%t", audit)
		}
	}
}

func TestGuardLimits(t *testing.T) {
	g, b, r := flowGuard(false)
	g.Before(r)
	g.Chunk(api.StreamChunkInterceptRequest{RequestID: r.RequestID, Body: []byte(`data: {"partial":`)})
	p := g.pending[r.RequestID]
	if len(p.partial)+len(p.Output)+len(p.Request) != 0 {
		t.Fatal("retained body with audit disabled")
	}
	g.bytes = maxPendingBytes
	other := r
	other.RequestID = "another"
	if g.Before(other).StatusCode != http.StatusServiceUnavailable {
		t.Fatal("accepted over budget")
	}
	b.writeErr = ErrUnavailable
	g.Complete(api.RequestCompletion{RequestID: r.RequestID, Outcome: api.RequestCompletionFailed, StatusCode: http.StatusBadRequest, Error: codexFailure})
	if !g.fault.Load() || g.Before(r).StatusCode != http.StatusServiceUnavailable {
		t.Fatal("failed to latch Observe error")
	}
	r.SourceFormat = "other"
	if g.Before(r).Terminate {
		t.Fatal("blocked unrelated request")
	}
	g, b, r = flowGuard(false)
	b.hitErr = ErrUnavailable
	if g.Before(r).StatusCode != http.StatusServiceUnavailable || !g.fault.Load() {
		t.Fatal("failed to latch Hit error")
	}
}

func TestWarningWindow(t *testing.T) {
	const (
		catalog  = 128_000
		fallback = 64_000
	)
	for _, tc := range []struct {
		name   string
		result func() (int64, error)
		want   int64
	}{
		{"catalog", func() (int64, error) { return catalog, nil }, catalog},
		{"nil", nil, fallback},
		{"error", func() (int64, error) { return catalog, errors.New("PRIVATE") }, fallback},
		{"zero", func() (int64, error) { return 0, nil }, fallback},
		{"negative", func() (int64, error) { return -1, nil }, fallback},
		{"panic", func() (int64, error) { panic("PRIVATE") }, fallback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := storeConfig(t)
			cfg.SessionHeader, cfg.Audit, cfg.WarningContextFallback = "Session_id", false, fallback
			_, _, r := flowGuard(false)
			r.Stream, r.RequestedModel = false, "PRIVATE-model"

			var calls atomic.Int32
			lookup := func(model string) (int64, error) {
				calls.Add(1)
				if model != r.RequestedModel {
					t.Errorf("looked up %q instead of requested model", model)
				}
				return tc.result()
			}
			if tc.result == nil {
				lookup = nil
			}
			g, err := New(cfg, lookup)
			storeOK(t, err)
			t.Cleanup(func() { storeOK(t, g.Close()) })
			s := g.backend.(*Store)
			if !reflect.DeepEqual(g.Before(r), api.RequestInterceptResponse{}) || calls.Load() != 0 {
				t.Fatal("intercept or lookup on miss")
			}
			g.Complete(api.RequestCompletion{RequestID: r.RequestID, Outcome: api.RequestCompletionFailed, StatusCode: http.StatusBadRequest, Error: codexFailure})
			if calls.Load() != 0 {
				t.Fatal("lookup on first failure")
			}
			storeExec(t, s, `UPDATE guard_settings SET mode='block'`)
			r.RequestID = "block"
			if hit := g.Before(r); hit.StatusCode != http.StatusBadRequest || calls.Load() != 0 {
				t.Fatal("expected block without lookup")
			}

			storeExec(t, s, `UPDATE guard_settings SET mode='warning'`)
			var logs bytes.Buffer
			defer log.SetOutput(log.Writer())
			log.SetOutput(&logs)
			var hits [4]api.RequestInterceptResponse
			var wg sync.WaitGroup
			for i := range hits {
				wg.Go(func() {
					req := r
					req.RequestID = fmt.Sprintf("warning-%d", i)
					hits[i] = g.Before(req)
				})
			}
			wg.Wait()
			for _, hit := range hits {
				checkWarning(t, hit, jsonMedia)
				obj, ok := uniqueObject(hit.ResponseBody)
				if !ok || !reflect.DeepEqual(obj["usage"], wantUsage(responsesPath, tc.want)) {
					t.Fatalf("unexpected warning: %s", hit.ResponseBody)
				}
			}
			if g.fault.Load() || (lookup != nil && calls.Load() != int32(len(hits))) {
				t.Fatalf("fault=%t, lookups=%d", g.fault.Load(), calls.Load())
			}
			if tc.want == fallback {
				if bytes.Count(logs.Bytes(), []byte("\n")) != 1 || strings.Contains(logs.String(), "PRIVATE") {
					t.Fatal("expected one sanitized fallback warning")
				}
			} else if logs.Len() != 0 {
				t.Fatal("unexpected log on successful lookup")
			}

			storeExec(t, s, `CREATE TEMP TRIGGER deny_hit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'denied'); END`)
			before := calls.Load()
			r.RequestID = "storage-fault"
			if hit := g.Before(r); hit.StatusCode != http.StatusServiceUnavailable || calls.Load() != before {
				t.Fatal("expected storage failure without lookup")
			}
		})
	}
}

func TestGuardNew(t *testing.T) {
	g, err := New(Config{}, nil)
	if err != nil || g.Close() != nil {
		t.Fatal("inactive guard requires files")
	}
	cfg := storeConfig(t)
	cfg.Audit = false
	for _, header := range []string{"Authorization", "proxy-authorization", "Cookie", "X-API-Key", "x-guard-operator", "X-MANAGEMENT-KEY"} {
		cfg.SessionHeader = header
		if _, err := New(cfg, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("session header %s: expected rejection, got %v", header, err)
		}
	}
	cfg.SessionHeader = "Session_id"
	g, err = New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, r := flowGuard(false)
	g.Before(r)
	g.Complete(api.RequestCompletion{RequestID: r.RequestID, Outcome: api.RequestCompletionFailed, StatusCode: http.StatusBadRequest, Error: codexFailure})
	r.RequestID = "hit"
	hit := g.Before(r)
	checkWarning(t, hit, "text/event-stream")
	frames := strings.Split(strings.TrimSuffix(string(hit.ResponseBody), "\n\n"), "\n\n")
	checkResponseStream(t, frames, defaultWarning, DefaultWarningContextFallback)
	r.RequestID, r.RequestedModel = "pass", "different"
	if g.Before(r).Terminate {
		t.Error("blocked different model")
	}
	storeCount(t, g.backend.(*Store), "SELECT count(*) FROM audit_snapshots", 0)
	if err := errors.Join(g.Close(), g.Close()); err != nil || g.bytes != 0 || len(g.pending) != 0 {
		t.Fatal("shutdown failed", err)
	}
}
