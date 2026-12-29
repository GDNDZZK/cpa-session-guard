package main

import (
	"crypto/rand"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GDNDZZK/cpa-session-guard/internal/guard"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	wire "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi/v2"
	api "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// Decode by host field names, independently of the plugin's projection.
type hostRegistration struct {
	Schema uint32          `json:"schema_version"`
	Info   api.Metadata    `json:"metadata"`
	Caps   map[string]bool `json:"capabilities"`
}

func rpc(t *testing.T, method string, in, out any) error {
	t.Helper()
	return rpcWithHost(t, nil, method, in, out)
}

func rpcWithHost(t *testing.T, host wire.InvokeFunc, method string, in, out any) error {
	t.Helper()
	key, ok := wire.Lookup(wire.Plugin, method)
	if !ok {
		t.Fatalf("unknown ABI method: %s", method)
	}
	frame, err := wire.Encode(key, wire.Request, in)
	if err != nil {
		t.Fatal(err)
	}
	defer frame.Expire()
	reply, err := wire.Handle(frame, host, dispatch)
	if err != nil {
		t.Fatal(err)
	}
	defer reply.Expire()
	return wire.Decode(reply, out)
}

func invoke(t *testing.T, method string, in, out any) {
	t.Helper()
	if err := rpc(t, method, in, out); err != nil {
		t.Fatalf("%s: %v", method, err)
	}
}

func configRequest(yaml string) map[string]any {
	return map[string]any{"schema_version": pluginabi.SchemaVersion, "config_yaml": []byte(yaml), "multi_auth_providers": true}
}

func TestRegistration(t *testing.T) {
	t.Setenv(rootEnv, t.TempDir())
	t.Cleanup(shutdown)
	var reg hostRegistration
	invoke(t, pluginabi.MethodPluginRegister, configRequest("enabled: true\npriority: 0"), &reg)
	info := reg.Info
	if reg.Schema != pluginabi.SchemaVersion || info.Name != "cpa-session-guard" || info.Version != version || info.Author != "GDNDZZK" {
		t.Fatal("invalid schema or metadata")
	}
	if info.GitHubRepository != "https://github.com/GDNDZZK/cpa-session-guard" || info.Logo != "" {
		t.Fatal("invalid repository or logo")
	}
	fields := map[string]api.ConfigFieldType{}
	for _, f := range info.ConfigFields {
		fields[f.Name] = f.Type
		if f.Name == "warning_context_fallback" && f.Default != guard.DefaultWarningContextFallback {
			t.Fatalf("unexpected fallback metadata default: %v", f.Default)
		}
	}
	wantFields := map[string]api.ConfigFieldType{
		"active": api.ConfigFieldTypeBoolean, "audit": api.ConfigFieldTypeBoolean, "session_header": api.ConfigFieldTypeString,
		"warning_context_fallback": api.ConfigFieldTypeInteger,
	}
	if !maps.Equal(fields, wantFields) {
		t.Fatal("unexpected configuration fields")
	}
	if state.cfg.WarningContextFallback != guard.DefaultWarningContextFallback {
		t.Fatal("missing context fallback default")
	}
	if !reg.Caps["management_api"] || reg.Caps["request_interceptor"] || reg.Caps["response_stream_interceptor"] {
		t.Fatal("inactive instance must expose management only")
	}

	var routes struct {
		API  []api.ManagementRoute `json:"routes"`
		Page []api.ResourceRoute   `json:"resources"`
	}
	invoke(t, pluginabi.MethodManagementRegister, nil, &routes)
	if len(routes.API) != 1 || routes.API[0].Path != "/session-guard/api" || len(routes.Page) != 1 || routes.Page[0].Menu != "Session Guard" {
		t.Fatal("unexpected route projection")
	}
	var page api.ManagementResponse
	invoke(t, pluginabi.MethodManagementHandle, api.ManagementRequest{Method: http.MethodGet, Path: "/v0/resource/plugins/cpa-session-guard/page"}, &page)
	if page.StatusCode != http.StatusOK || len(page.Body) == 0 {
		t.Fatal("inactive menu unavailable")
	}

	current := state.current
	invoke(t, pluginabi.MethodPluginQuiesce, nil, &struct{}{})
	if state.current != current {
		t.Fatal("quiesce discarded the active generation")
	}
	if err := rpc(t, pluginabi.MethodModelRoute, nil, &struct{}{}); err == nil || err.Error() != "unsupported method" {
		t.Fatal("unsupported method was not rejected")
	}
	for _, bad := range []any{
		lifecycle{SchemaVersion: pluginabi.SchemaVersion - 1}, lifecycle{SchemaVersion: pluginabi.SchemaVersion + 1},
		configRequest("active: sentinel"), configRequest("active: true\nactive: false"),
		configRequest("root: /sentinel"), configRequest("active: true\nsession_header: X-Session-ID"),
	} {
		err := rpc(t, pluginabi.MethodPluginReconfigure, bad, &reg)
		if err == nil || strings.Contains(err.Error(), "sentinel") || state.current != current {
			t.Fatal("unsafe failed reconfiguration")
		}
	}
	for _, bad := range []string{"0", "-1", "1.0", `"1"`, "true", "null", "2147483648", "18446744073709551616", "1\nwarning_context_fallback: 2"} {
		raw := "warning_context_fallback: " + bad
		if _, err := parseConfig([]byte(raw)); err != guard.ErrInvalid {
			t.Fatalf("%q: expected invalid configuration, got %v", raw, err)
		}
		if err := rpc(t, pluginabi.MethodPluginReconfigure, configRequest(raw), &reg); err == nil || state.current != current {
			t.Fatalf("%q: invalid reconfiguration changed the guard", raw)
		}
	}
	var resp api.RequestInterceptResponse
	invoke(t, pluginabi.MethodRequestInterceptBefore, map[string]any{"Body": true}, &resp)
	if !resp.Terminate || resp.StatusCode != http.StatusServiceUnavailable || string(resp.ResponseBody) != `{"error":{"code":"guard_unavailable"}}` {
		t.Fatal("malformed before must return a local 503")
	}
	shutdown()
	shutdown()
	if state.current != nil {
		t.Fatal("shutdown retained the instance")
	}
}

func prepareRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "guard")
	t.Setenv(rootEnv, root)
	t.Cleanup(shutdown)
	for _, dir := range []string{"", "data", "keys"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, path), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("data/initialize", nil)
	for _, name := range []string{"index", "audit"} {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		write("keys/"+name+".key", key)
	}
	return root
}

func TestReconfigure(t *testing.T) {
	root := prepareRoot(t)
	const active = "active: true\nsession_header: X-Session-ID\n"
	var reg hostRegistration
	invoke(t, pluginabi.MethodPluginRegister, configRequest(active), &reg)
	want := map[string]bool{
		"request_interceptor": true, "request_interceptor_omit_body_after": true,
		"request_lifecycle_plugin": true, "management_api": true,
		"response_stream_interceptor": true, "stream_chunk_omit_request_bodies_on_header_init": true,
	}
	if !maps.Equal(reg.Caps, want) || state.cfg.Audit {
		t.Fatal("invalid active capabilities or audit default")
	}
	current := state.current
	custom := configRequest(active + "warning_context_fallback: 2147483647")
	invoke(t, pluginabi.MethodPluginReconfigure, custom, &reg)
	if state.current == current || state.cfg.WarningContextFallback != 2147483647 {
		t.Fatal("fallback reconfiguration failed")
	}
	current = state.current
	keyPath := filepath.Join(root, "keys", "audit.key")
	if err := os.Chmod(keyPath, 0000); err != nil {
		t.Fatal(err)
	}
	invoke(t, pluginabi.MethodPluginReconfigure, custom, &reg)
	if state.current != current {
		t.Fatal("repeated registration recreated the guard")
	}
	audit := configRequest(active + "audit: true")
	if err := rpc(t, pluginabi.MethodPluginReconfigure, audit, &reg); err == nil || state.current != current || state.cfg.Audit {
		t.Fatal("failed reconfiguration replaced the guard")
	}
	if state.cfg.WarningContextFallback != 2147483647 {
		t.Fatal("failed reconfiguration lost the previous fallback")
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		t.Fatal(err)
	}
	invoke(t, pluginabi.MethodPluginReconfigure, audit, &reg)
	if state.current == current || !state.cfg.Audit || state.cfg.WarningContextFallback != guard.DefaultWarningContextFallback {
		t.Fatal("audit reconfiguration failed")
	}
	current = state.current
	invoke(t, pluginabi.MethodPluginReconfigure, configRequest(active+"audit: false"), &reg)
	if state.current == current || state.cfg.Audit || !state.cfg.Active {
		t.Fatal("disabling audit failed")
	}

	var resp api.RequestInterceptResponse
	req := api.RequestInterceptRequest{RequestID: "test", Body: []byte(`{}`)}
	for _, method := range []string{pluginabi.MethodRequestInterceptBefore, pluginabi.MethodRequestInterceptAfter} {
		invoke(t, method, req, &resp)
		if resp.Terminate || resp.Body != nil || resp.Headers != nil {
			t.Fatal("unmatched request modified")
		}
	}
	var chunk api.StreamChunkInterceptResponse
	invoke(t, pluginabi.MethodResponseInterceptStreamChunk, api.StreamChunkInterceptRequest{RequestID: req.RequestID, Body: []byte(`{}`)}, &chunk)
	if chunk.DropChunk || chunk.Body != nil {
		t.Fatal("chunk modified")
	}
	invoke(t, pluginabi.MethodRequestComplete, api.RequestCompletion{RequestID: req.RequestID}, &struct{}{})
	invoke(t, pluginabi.MethodPluginReconfigure, configRequest("active: false"), &reg)
	if state.cfg.Active || state.cfg.Audit || !reg.Caps["management_api"] {
		t.Fatal("deactivation failed")
	}
}

func TestCatalogWindow(t *testing.T) {
	prepareRoot(t)
	const model = "test-model"
	const fallback = 32000
	var calls int
	var answer any
	host := func(frame *wire.Frame, consume func(*wire.Frame) error) error {
		calls++
		if frame.Key.Direction != wire.Host || frame.Key.Name() != pluginabi.MethodHostModelCatalog || frame.Kind != wire.Request {
			t.Fatalf("unexpected callback: %v", frame.Key)
		}
		var req map[string]any
		if err := wire.Decode(frame, &req); err != nil || len(req) != 1 || req["model"] != model {
			t.Fatalf("unexpected catalog request: %v (%v)", req, err)
		}

		kind := uint32(wire.Success)
		_, failed := answer.(error)
		if failed {
			kind = wire.Failure
		}
		reply, err := wire.Encode(frame.Key, kind, answer)
		if err != nil {
			t.Fatal(err)
		}
		defer reply.Expire()
		err = consume(reply)
		if (err != nil) != failed {
			t.Fatalf("unexpected catalog reply decode result: %v", err)
		}
		return err
	}

	cfg := configRequest("active: true\nsession_header: X-Session-ID\nwarning_context_fallback: 32000")
	if err := rpcWithHost(t, host, pluginabi.MethodPluginRegister, cfg, &hostRegistration{}); err != nil {
		t.Fatal(err)
	}

	// The registration frame has expired; later calls supply no callback.
	req := api.RequestInterceptRequest{
		RequestID: "first", RequestedModel: model, Model: "resolved-model", SourceFormat: "openai-response",
		Headers: http.Header{"X-Session-ID": {"test-session"}}, Metadata: map[string]any{"request_path": "/v1/responses"},
		Body: []byte(`{"instructions":"test","input":"hello","max_context_length":999}`),
	}
	var first api.RequestInterceptResponse
	invoke(t, pluginabi.MethodRequestInterceptBefore, req, &first)
	invoke(t, pluginabi.MethodRequestComplete, api.RequestCompletion{
		RequestID: req.RequestID, Outcome: api.RequestCompletionFailed, StatusCode: http.StatusBadRequest,
		Error: `{"error":{"code":"content_policy_violation"}}`,
	}, &struct{}{})
	if first.Terminate || calls != 0 {
		t.Fatal("unexpected interception or lookup on the first request")
	}

	type entry = api.HostModelCatalogEntry
	catalog := func(models ...entry) api.HostModelCatalogResponse {
		return api.HostModelCatalogResponse{Models: models}
	}
	for _, tc := range []struct {
		name   string
		answer any
		want   int64
	}{
		{"explicit", catalog(entry{ID: model, MaxContextLength: 123, ContextLength: 456}), 123},
		{"context", catalog(entry{ID: model, MaxContextLength: -1, ContextLength: 456}), 456},
		{"missing", catalog(), fallback},
		{"alias", catalog(entry{ID: "TEST-MODEL", Name: model, ContextLength: 456}), fallback},
		{"conflict", catalog(entry{ID: model, ContextLength: 123}, entry{ID: model, ContextLength: 456}), fallback},
		{"limits", catalog(entry{ID: model, InputTokenLimit: 100, OutputTokenLimit: 200, ContextLength: -1}), fallback},
		{"failure", pluginabi.NewError("catalog_error", "catalog unavailable"), fallback},
		{"recovery", catalog(entry{ID: model, ContextLength: 789}), 789},
	} {
		answer = tc.answer
		calls = 0
		req.RequestID = tc.name
		var resp api.RequestInterceptResponse
		invoke(t, pluginabi.MethodRequestInterceptBefore, req, &resp)
		if calls != 1 || !resp.Terminate || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: calls=%d terminate=%t status=%d", tc.name, calls, resp.Terminate, resp.StatusCode)
		}
		var body struct{ Usage map[string]int64 }
		if err := json.Unmarshal(resp.ResponseBody, &body); err != nil || body.Usage["input_tokens"] != tc.want {
			t.Fatalf("%s: usage=%v want %d (%v)", tc.name, body.Usage, tc.want, err)
		}
	}
}
