package main

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	key, ok := wire.Lookup(wire.Plugin, method)
	if !ok {
		t.Fatalf("unknown ABI method: %s", method)
	}
	frame, err := wire.Encode(key, wire.Request, in)
	if err != nil {
		t.Fatal(err)
	}
	defer frame.Expire()
	reply, err := wire.Handle(frame, nil, dispatch)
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
	}
	wantFields := map[string]api.ConfigFieldType{
		"active": api.ConfigFieldTypeBoolean, "audit": api.ConfigFieldTypeBoolean, "session_header": api.ConfigFieldTypeString,
	}
	if !maps.Equal(fields, wantFields) {
		t.Fatal("unexpected configuration fields")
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

func TestReconfigure(t *testing.T) {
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
	permit := func(permissions string) {
		data := fmt.Sprintf(`{%s,"operators":[{"id":"test","sha256":"%x","admin":true}]}`, permissions, sha256.Sum256([]byte("test")))
		write("keys/operators.json", []byte(data))
	}
	permit(`"audit":false`)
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
	invoke(t, pluginabi.MethodPluginReconfigure, configRequest(active), &reg)
	if state.current != current {
		t.Fatal("repeated registration recreated the guard")
	}
	audit := configRequest(active + "audit: true")
	if err := rpc(t, pluginabi.MethodPluginReconfigure, audit, &reg); err == nil || state.current != current {
		t.Fatal("audit enabled without permission")
	}
	permit(`"audit":true`)
	if err := rpc(t, pluginabi.MethodPluginReconfigure, audit, &reg); err == nil || state.current != current || state.cfg.Audit {
		t.Fatal("legacy permission enabled original snapshots or replaced the guard")
	}
	permit(`"audit":true,"original":true`)
	invoke(t, pluginabi.MethodPluginReconfigure, audit, &reg)
	if state.current == current || !state.cfg.Audit {
		t.Fatal("audit reconfiguration failed")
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
