package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	api "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	adminPath  = "/v0/management/session-guard/api"
	publicPath = "/v0/resource/plugins/cpa-session-guard/page"
)

func adminToken(id string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(id)))
}

func adminConfig(t *testing.T) Config {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"data", "keys"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	operators := fmt.Sprintf(`{"audit":true,"original":true,"operators":[
		{"id":"reader","sha256":"%x","view":true},
		{"id":"manager","sha256":"%x","admin":true}]}`,
		sha256.Sum256([]byte(adminToken("reader"))), sha256.Sum256([]byte(adminToken("manager"))))
	for path, content := range map[string]string{
		"data/initialize": "", "keys/operators.json": operators,
		"keys/index.key": strings.Repeat("i", 32), "keys/audit.key": strings.Repeat("a", 32),
	} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return Config{Root: root, SessionHeader: "X-Session", Active: true, Audit: true}
}

func openAdmin(t *testing.T, cfg Config) *Guard {
	t.Helper()
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := g.Close(); err != nil {
			t.Error(err)
		}
	})
	return g
}

func recordAdminTurn(t *testing.T, g *Guard, id string) {
	t.Helper()
	turn := Turn{ID: id, Endpoint: "/v1/responses", Key: Key{Session: "private-session", Model: "sample"},
		Request: json.RawMessage(fmt.Sprintf(`{"input":"private-body-%s"}`, id))}
	failure := Failure{Code: "content_policy_violation", Source: "lifecycle", Status: http.StatusBadRequest}
	if err := g.backend.Observe(&turn, failure); err != nil {
		t.Fatal(err)
	}
}

func checkAdmin(t *testing.T, g *Guard, r api.ManagementRequest, want int) []byte {
	t.Helper()
	resp := g.Handle(r)
	if resp.StatusCode != want {
		t.Fatalf("status %d, want %d", resp.StatusCode, want)
	}
	if resp.Headers.Get("Cache-Control") != "no-store" || resp.Headers.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing private response headers")
	}
	if want != http.StatusOK && bytes.Contains(resp.Body, []byte("private-")) {
		t.Fatal("sensitive data in error")
	}
	return resp.Body
}

func postAdmin(t *testing.T, g *Guard, id string, req adminRequest, want int) []byte {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return checkAdmin(t, g, api.ManagementRequest{Method: http.MethodPost, Path: adminPath,
		Headers: http.Header{operatorHeader: {adminToken(id)}}, Body: body}, want)
}

func TestAdmin(t *testing.T) {
	routes, resources := Routes()
	if len(routes) != 1 || routes[0].Method != http.MethodPost || routes[0].Path != "/session-guard/api" || routes[0].Menu != "" {
		t.Fatal("unexpected management routes")
	}
	if len(resources) != 1 || resources[0].Path != "/page" || resources[0].Menu != "Session Guard" {
		t.Fatal("unexpected public resources")
	}
	page := api.ManagementRequest{Method: http.MethodGet, Path: publicPath}
	off := openAdmin(t, Config{})
	public := checkAdmin(t, off, page, http.StatusOK)
	postAdmin(t, off, "reader", adminRequest{Op: "list"}, http.StatusServiceUnavailable)
	g := openAdmin(t, adminConfig(t))
	recordAdminTurn(t, g, "one")
	recordAdminTurn(t, g, "two")
	if !bytes.Equal(public, checkAdmin(t, g, page, http.StatusOK)) || bytes.Contains(public, []byte("private-")) {
		t.Fatal("public page is not static")
	}
	for _, r := range []api.ManagementRequest{
		{Method: http.MethodGet, Path: adminPath}, {Method: http.MethodPost, Path: publicPath},
		{Method: http.MethodGet, Path: publicPath + "/"}, {Method: http.MethodPost, Path: adminPath + "/"},
	} {
		checkAdmin(t, g, r, http.StatusForbidden)
	}

	r := api.ManagementRequest{Method: http.MethodPost, Path: adminPath, Body: []byte(`{"op":"list"}`)}
	for _, h := range []http.Header{
		{"X-Guard-Actor": {"reader"}, "X-Forwarded-For": {"127.0.0.1"}},
		{operatorHeader: {adminToken("reader"), adminToken("reader")}},
		{operatorHeader: {adminToken("reader")}, "x-guard-operator": {adminToken("manager")}},
	} {
		r.Headers = h
		checkAdmin(t, g, r, http.StatusForbidden)
	}
	r.Headers = http.Header{operatorHeader: {adminToken("reader")}}
	for _, body := range []string{`{"op":"list","op":"view"}`, `{"op":"list","Actor":"reader"}`, `{"op":"list"} {}`, `{"op":"unknown"}`, strings.Repeat(" ", maxAdminBody) + `{"op":"list"}`} {
		r.Body = []byte(body)
		checkAdmin(t, g, r, http.StatusBadRequest)
	}

	q := Filter{Session: "private-session", Model: "sample", Code: "content_policy_violation", Action: "preserve_error", Limit: 1}
	var versionID int64
	for _, expected := range []string{"two", "one"} {
		body := postAdmin(t, g, "reader", adminRequest{Op: "list", Filter: q}, http.StatusOK)
		var result adminPageResult
		if err := json.Unmarshal(body, &result); err != nil {
			t.Fatal(err)
		}
		if len(result.Events) != 1 || result.Events[0].RequestID != expected || !result.View || result.Admin || !result.Audit {
			t.Fatal("wrong metadata or permissions")
		}
		if result.Events[0].SessionMask == "" || bytes.Contains(body, []byte("private-")) || (result.Next != "") != (expected == "two") {
			t.Fatal("metadata leak or bad cursor")
		}
		versionID, q.Cursor = result.Events[0].VersionID, result.Next
	}

	view := adminRequest{Op: "view", VersionID: versionID}
	postAdmin(t, g, "manager", view, http.StatusForbidden)
	postAdmin(t, g, "unknown", view, http.StatusForbidden)
	postAdmin(t, g, "reader", adminRequest{Op: "read"}, http.StatusForbidden)
	body := postAdmin(t, g, "reader", view, http.StatusOK)
	var detail struct {
		CaptureMode       string `json:"capture_mode"`
		BusinessSessionID string `json:"business_session_id"`
		Request           struct {
			Input string `json:"input"`
		} `json:"request"`
	}
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatal(err)
	}
	if detail.CaptureMode != "original" || detail.BusinessSessionID != "private-session" || detail.Request.Input != "private-body-one" {
		t.Fatal("wrong original snapshot")
	}
	db := g.backend.(*Store).db
	var count int
	err := db.QueryRow(`SELECT count(DISTINCT request_id) FROM audit_events WHERE action='view_snapshot'
		AND ((actor IN ('manager','anonymous') AND result='denied') OR (actor='reader' AND result='success'))`).Scan(&count)
	if err != nil || count != 3 {
		t.Fatalf("view audit count %d: %v", count, err)
	}
	if _, err := db.Exec(`CREATE TRIGGER deny_log BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'private-log'); END`); err != nil {
		t.Fatal(err)
	}
	postAdmin(t, g, "reader", view, http.StatusServiceUnavailable)
}

func TestSettings(t *testing.T) {
	cfg := adminConfig(t)
	g := openAdmin(t, cfg)
	recordAdminTurn(t, g, "first")
	recordAdminTurn(t, g, "second")
	configure := func(op string, p Preview) Preview {
		t.Helper()
		req := adminRequest{Op: op, Preview: p, Confirm: op == "save"}
		body := postAdmin(t, g, "manager", req, http.StatusOK)
		var result Preview
		if err := json.Unmarshal(body, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	initial := configure("read", Preview{})
	change := initial
	change.Settings.MaxSnapshots = 1
	change.Settings.Mode = "block"
	change.Settings.Warning = "本地提示 <文本>"
	p := configure("preview", change)
	if p.Count != 2 || p.Deletes != 1 {
		t.Fatal("wrong deletion preview")
	}
	postAdmin(t, g, "manager", adminRequest{Op: "save", Preview: p}, http.StatusBadRequest)
	if configure("read", Preview{}) != initial {
		t.Fatal("unconfirmed preview changed settings")
	}
	p = configure("preview", change)
	recordAdminTurn(t, g, "third")
	postAdmin(t, g, "manager", adminRequest{Op: "save", Preview: p, Confirm: true}, http.StatusConflict)
	p = configure("preview", change)
	if p.Deletes != 2 {
		t.Fatal("preview did not refresh")
	}
	saved := configure("save", p)
	change.Settings.Revision++
	if saved.Settings != change.Settings {
		t.Fatal("settings were not saved")
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	g = openAdmin(t, cfg)
	reloaded := configure("read", Preview{})
	if reloaded.Settings != saved.Settings || reloaded.Count != 1 {
		t.Fatal("unexpected settings or capacity after restart")
	}
	postAdmin(t, g, "reader", adminRequest{Op: "view", VersionID: 1}, http.StatusGone)
}

func TestLoadActors(t *testing.T) {
	cfg := adminConfig(t)
	path := filepath.Join(cfg.Root, "keys", "operators.json")
	op := fmt.Sprintf(`{"id":"alice","sha256":"%s"}`, adminToken("digest"))
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{
		`{"operators":[]}`, `{"audit":false,"audit":true,"operators":[` + op + `]}`,
		`{"Audit":true,"operators":[` + op + `]}`, `{"operators":[` + op + `,` + op + `]}`,
		`{"original":"true","operators":[` + op + `]}`, `{"original":false,"original":true,"operators":[` + op + `]}`,
		`{"operators":[{"id":"alice","sha256":"short"}]}`,
	} {
		write(bad)
		if _, _, err := loadActors(cfg.Root); err == nil {
			t.Fatal("accepted invalid operators file")
		}
	}
	for _, permissions := range []string{"", `"original":true,`, `"audit":true,"original":false,`, `"audit":true,`} {
		write(`{` + permissions + `"operators":[` + op + `]}`)
		if _, err := New(cfg); !errors.Is(err, ErrDenied) {
			t.Fatalf("audit without both permissions (%s): %v", permissions, err)
		}
	}

	cfg.Audit = false
	g := openAdmin(t, cfg)
	recordAdminTurn(t, g, "disabled")
	storeCount(t, g.backend.(*Store), "SELECT count(*) FROM audit_snapshots", 0)

	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadActors(cfg.Root); err == nil {
		t.Fatal("accepted public operators file")
	}
}
