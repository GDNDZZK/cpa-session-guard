package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	api "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	adminPath  = "/v0/management/session-guard/api"
	publicPath = "/v0/resource/plugins/cpa-session-guard/page"
)

func adminConfig(t *testing.T) Config {
	t.Helper()
	cfg := storeConfig(t)
	cfg.SessionHeader = "X-Session"
	return cfg
}

func openAdmin(t *testing.T, cfg Config) *Guard {
	t.Helper()
	g, err := New(cfg, nil)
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

func postAdmin(t *testing.T, g *Guard, req adminRequest, want int) []byte {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return checkAdmin(t, g, api.ManagementRequest{Method: http.MethodPost, Path: adminPath, Body: body}, want)
}

func TestAdminRoutes(t *testing.T) {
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
	postAdmin(t, off, adminRequest{Op: "list"}, http.StatusServiceUnavailable)
	if !bytes.Contains(public, []byte(`id="management"`)) || bytes.Contains(bytes.ToLower(public), []byte("operator")) {
		t.Fatal("unexpected login fields or headers")
	}
	remember := regexp.MustCompile(`(?i)<input\b[^>]*\sid="remember"[^>]*>`).Find(public)
	if !regexp.MustCompile(`(?i)\stype="checkbox"`).Match(remember) {
		t.Fatal("missing remember checkbox")
	}
	if regexp.MustCompile(`(?i)\schecked\b`).Match(remember) {
		t.Fatal("remember must be unchecked by default")
	}
	if !regexp.MustCompile(`(?i)<button\b[^>]*\sid="forget"[^>]*>`).Match(public) {
		t.Fatal("missing forget button")
	}

	_, script, opened := bytes.Cut(public, []byte("<script>"))
	script, _, closed := bytes.Cut(script, []byte("</script>"))
	if !opened || !closed || len(regexp.MustCompile(`(?i)<script\b`).FindAll(public, -1)) != 1 {
		t.Fatal("expected one embedded script")
	}
	digest := sha256.Sum256(script)
	csp := strings.Split(off.Handle(page).Headers.Get("Content-Security-Policy"), "; ")
	for _, directive := range []string{
		"script-src 'sha256-" + base64.StdEncoding.EncodeToString(digest[:]) + "'",
		"frame-ancestors 'self'", "connect-src 'self'", "form-action 'none'",
	} {
		if !slices.Contains(csp, directive) {
			t.Fatalf("missing page CSP directive: %s", directive)
		}
	}

	g := openAdmin(t, adminConfig(t))
	recordAdminTurn(t, g, "one")
	page.Query = url.Values{"op": {"view"}}
	page.Headers = http.Header{"X-Management-Key": {"private-key"}}
	if !bytes.Equal(public, checkAdmin(t, g, page, http.StatusOK)) || bytes.Contains(public, []byte("private-")) {
		t.Fatal("public page is not static")
	}
	for _, r := range []api.ManagementRequest{
		{Method: http.MethodGet, Path: adminPath}, {Method: http.MethodPost, Path: publicPath},
		{Method: http.MethodGet, Path: publicPath + "/"}, {Method: http.MethodPost, Path: adminPath + "/"},
		{Method: http.MethodPost, Path: "/v8/management/plugin-routes/cpa-session-guard/session-guard/api"},
	} {
		checkAdmin(t, g, r, http.StatusForbidden)
	}

	r := api.ManagementRequest{Method: http.MethodPost, Path: adminPath, Body: []byte(`{"op":"list"}`)}
	r.Query = url.Values{"op": {"list"}}
	checkAdmin(t, g, r, http.StatusBadRequest)
	r.Query = nil
	for _, body := range []string{
		`{"op":"list","op":"view"}`, `{"op":"list","actor":"reader"}`, `{"Op":"list"}`,
		`{"op":"list","filter":{"Limit":1}}`, `{"op":"list","filter":null}`, `{"op":"list"} {}`,
		`{"op":"unknown"}`, strings.Repeat(" ", maxAdminBody) + `{"op":"list"}`,
	} {
		r.Body = []byte(body)
		checkAdmin(t, g, r, http.StatusBadRequest)
	}
}

func TestAdmin(t *testing.T) {
	g := openAdmin(t, adminConfig(t))
	recordAdminTurn(t, g, "one")
	recordAdminTurn(t, g, "two")

	q := Filter{Session: "private-session", Model: "sample", Code: "content_policy_violation", Action: "preserve_error", Limit: 1}
	var versionID int64
	for _, expected := range []string{"two", "one"} {
		body := postAdmin(t, g, adminRequest{Op: "list", Filter: q}, http.StatusOK)
		var result struct {
			Page
			Audit bool `json:"audit"`
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&result); err != nil {
			t.Fatal(err)
		}
		if len(result.Events) != 1 || result.Events[0].RequestID != expected || !result.Audit {
			t.Fatal("wrong metadata or audit state")
		}
		if result.Events[0].SessionMask == "" || bytes.Contains(body, []byte("private-")) || (result.Next != "") != (expected == "two") {
			t.Fatal("metadata leak or bad cursor")
		}
		versionID, q.Cursor = result.Events[0].VersionID, result.Next
	}

	view := adminRequest{Op: "view", VersionID: versionID}
	body := postAdmin(t, g, view, http.StatusOK)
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
	s := g.backend.(*Store)
	postAdmin(t, g, adminRequest{Op: "view"}, http.StatusBadRequest)
	postAdmin(t, g, adminRequest{Op: "view", VersionID: 99}, http.StatusGone)
	storeCount(t, s, "SELECT count(*) FROM audit_events", 2)

	storeExec(t, s, `CREATE TEMP TRIGGER deny_log BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'private-log'); END`)
	r := api.ManagementRequest{Method: http.MethodPost, Path: adminPath,
		Headers: http.Header{"X-Guard-Operator": {"private-old"}, "X-Guard-Actor": {"private-actor"}},
		Body:    []byte(fmt.Sprintf(`{"op":"view","version_id":%d}`, versionID))}
	if !bytes.Equal(body, checkAdmin(t, g, r, http.StatusOK)) {
		t.Fatal("repeated view changed with legacy headers or unavailable log")
	}
	postAdmin(t, g, adminRequest{Op: "read"}, http.StatusServiceUnavailable)
	storeExec(t, s, "DROP TRIGGER deny_log")
	storeExec(t, s, "UPDATE audit_snapshots SET ciphertext=zeroblob(length(ciphertext))")
	postAdmin(t, g, view, http.StatusServiceUnavailable)
	storeCount(t, s, "SELECT count(*) FROM audit_events", 2)
}

func TestSettings(t *testing.T) {
	cfg := adminConfig(t)
	g := openAdmin(t, cfg)
	recordAdminTurn(t, g, "first")
	recordAdminTurn(t, g, "second")
	configure := func(op string, p Preview) Preview {
		t.Helper()
		req := adminRequest{Op: op, Preview: p, Confirm: op == "save"}
		body := postAdmin(t, g, req, http.StatusOK)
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
	postAdmin(t, g, adminRequest{Op: "save", Preview: p}, http.StatusBadRequest)
	if configure("read", Preview{}) != initial {
		t.Fatal("unconfirmed preview changed settings")
	}

	s := g.backend.(*Store)
	storeCount(t, s, `SELECT count(DISTINCT request_id) FROM audit_events
		WHERE event_type='management' AND request_id<>'' AND actor='' AND target_version_id IS NULL AND result='success'`, 3)
	other := change
	other.Settings.Warning = "another preview"
	configure("preview", other)
	confirm := adminRequest{Op: "save", Preview: p, Confirm: true}
	postAdmin(t, g, confirm, http.StatusConflict)

	// A newer legacy preview with the matching digest must not authorize this save.
	storeExec(t, s, `INSERT INTO audit_events(at,request_id,event_type,action,reason,source,actor,preview_hash)
		SELECT at,'legacy',event_type,action,reason,source,'legacy',preview_hash FROM audit_events
		WHERE action='preview' ORDER BY id LIMIT 1`)
	postAdmin(t, g, confirm, http.StatusConflict)

	p = configure("preview", change)
	recordAdminTurn(t, g, "third")
	postAdmin(t, g, adminRequest{Op: "save", Preview: p, Confirm: true}, http.StatusConflict)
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
	cfg.Audit = false
	g = openAdmin(t, cfg)
	reloaded := configure("read", Preview{})
	if reloaded.Settings != saved.Settings || reloaded.Count != 1 {
		t.Fatal("unexpected settings or capacity after restart")
	}
	postAdmin(t, g, adminRequest{Op: "view", VersionID: 1}, http.StatusGone)
	postAdmin(t, g, adminRequest{Op: "view", VersionID: 3}, http.StatusOK)
	storeCount(t, g.backend.(*Store), "SELECT count(*) FROM audit_events WHERE actor='legacy'", 1)
}
