package guard

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"

	api "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	adminRoute      = "/session-guard/api"
	pageRoute       = "/page"
	operatorHeader  = "X-Guard-Operator"
	maxOperatorFile = 64 << 10
	maxAdminBody    = 16 << 10
)

//go:embed page.html
var adminPage []byte

var (
	operatorID  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	operatorHex = regexp.MustCompile(`^[a-f0-9]{64}$`)
	adminField  = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
)

type operatorFile struct {
	Audit     bool `json:"audit"`
	Original  bool `json:"original"`
	Operators []struct {
		ID     string `json:"id"`
		SHA256 string `json:"sha256"`
		View   bool   `json:"view"`
		Admin  bool   `json:"admin"`
	} `json:"operators"`
}

type adminRequest struct {
	Op        string  `json:"op"`
	Filter    Filter  `json:"filter"`
	VersionID int64   `json:"version_id"`
	Preview   Preview `json:"preview"`
	Confirm   bool    `json:"confirm"`
}

type adminPageResult struct {
	Page
	Audit bool `json:"audit"`
	View  bool `json:"view"`
	Admin bool `json:"admin"`
}

// encoding/json otherwise accepts case variants of the same field.
func validAdminFields(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if !adminField.MatchString(key) || !validAdminFields(child) {
				return false
			}
		}
	case []any:
		for _, child := range v {
			if !validAdminFields(child) {
				return false
			}
		}
	}
	return value != nil
}

func decodeAdmin(raw []byte, dest any) error {
	fields, ok := uniqueObject(raw)
	if !ok || !validAdminFields(fields) {
		return ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dest); err != nil {
		return ErrInvalid
	}
	return nil
}

func loadActors(root string) (map[[32]byte]Actor, bool, error) {
	if err := checkPrivateDir(root); err != nil {
		return nil, false, err
	}
	keys := filepath.Join(root, "keys")
	if err := checkPrivateDir(keys); err != nil {
		return nil, false, err
	}
	raw, err := readPrivateFile(filepath.Join(keys, "operators.json"), maxOperatorFile)
	if err != nil {
		return nil, false, err
	}
	var file operatorFile
	if err := decodeAdmin(raw, &file); err != nil || len(file.Operators) == 0 {
		return nil, false, ErrInvalid
	}

	actors := make(map[[32]byte]Actor)
	seen := make(map[string]bool)
	for _, op := range file.Operators {
		if !operatorID.MatchString(op.ID) || op.ID == "anonymous" || seen[op.ID] {
			return nil, false, ErrInvalid
		}
		digest, err := hex.DecodeString(op.SHA256)
		if err != nil || !operatorHex.MatchString(op.SHA256) {
			return nil, false, ErrInvalid
		}
		key := [32]byte(digest)
		if _, exists := actors[key]; exists {
			return nil, false, ErrInvalid
		}
		seen[op.ID] = true
		actors[key] = Actor{ID: op.ID, View: op.View, Admin: op.Admin}
	}
	return actors, file.Audit && file.Original, nil
}

func (g *Guard) actor(h http.Header) Actor {
	var token string
	for name := range h {
		if !strings.EqualFold(name, operatorHeader) {
			continue
		}
		values := h[name]
		if token != "" || len(values) != 1 || !operatorHex.MatchString(values[0]) {
			return Actor{}
		}
		token = values[0]
	}
	if token == "" {
		return Actor{}
	}
	return g.actors[sha256.Sum256([]byte(token))]
}

func Routes() ([]api.ManagementRoute, []api.ResourceRoute) {
	return []api.ManagementRoute{{Method: http.MethodPost, Path: adminRoute}},
		[]api.ResourceRoute{{Path: pageRoute, Menu: "Session Guard"}}
}

func (g *Guard) Handle(r api.ManagementRequest) api.ManagementResponse {
	if r.Method == http.MethodGet && r.Path == "/v0/resource/plugins/cpa-session-guard"+pageRoute {
		return serveAdminPage()
	}
	if r.Method != http.MethodPost || r.Path != "/v0/management"+adminRoute {
		return adminError(ErrDenied)
	}
	if !g.cfg.Active {
		return adminError(ErrUnavailable)
	}
	if len(r.Body) > maxAdminBody || len(r.Query) != 0 {
		return adminError(ErrInvalid)
	}
	var req adminRequest
	if err := decodeAdmin(r.Body, &req); err != nil {
		return adminError(err)
	}
	result, err := g.manage(g.actor(r.Headers), req)
	if err != nil {
		return adminError(err)
	}
	if snapshot, ok := result.(json.RawMessage); ok {
		// Format before display to preserve numbers beyond JavaScript precision.
		defer clear(snapshot)
		var text bytes.Buffer
		if err := json.Indent(&text, snapshot, "", "  "); err != nil {
			return adminError(ErrUnavailable)
		}
		return adminResponse(http.StatusOK, text.Bytes())
	}
	body, err := json.Marshal(result)
	if err != nil {
		return adminError(ErrUnavailable)
	}
	return adminResponse(http.StatusOK, body)
}

func (g *Guard) manage(actor Actor, req adminRequest) (any, error) {
	switch req.Op {
	case "list":
		page, err := g.backend.List(actor, req.Filter)
		return adminPageResult{Page: page, Audit: g.cfg.Audit, View: actor.View, Admin: actor.Admin}, err
	case "view":
		// View also records unknown and unauthorized operators.
		return g.backend.View(actor, req.VersionID, rand.Text())
	case "read", "preview", "save":
		if req.Op == "save" && !req.Confirm {
			return nil, ErrInvalid
		}
		return g.backend.Configure(actor, req.Op, req.Preview, rand.Text())
	default:
		return nil, ErrInvalid
	}
}

func adminError(err error) api.ManagementResponse {
	switch {
	case errors.Is(err, ErrInvalid):
		return adminResponse(http.StatusBadRequest, []byte(`{"error":"invalid"}`))
	case errors.Is(err, ErrDenied):
		return adminResponse(http.StatusForbidden, []byte(`{"error":"denied"}`))
	case errors.Is(err, ErrConflict):
		return adminResponse(http.StatusConflict, []byte(`{"error":"conflict"}`))
	case errors.Is(err, ErrGone):
		return adminResponse(http.StatusGone, []byte(`{"error":"gone"}`))
	default:
		return adminResponse(http.StatusServiceUnavailable, []byte(`{"error":"unavailable"}`))
	}
}

func adminResponse(status int, body []byte) api.ManagementResponse {
	return api.ManagementResponse{StatusCode: status, Body: body, Headers: http.Header{
		"Content-Type":           {"application/json; charset=utf-8"},
		"Cache-Control":          {"no-store"},
		"X-Content-Type-Options": {"nosniff"},
		"Referrer-Policy":        {"no-referrer"},
	}}
}

func serveAdminPage() api.ManagementResponse {
	_, script, ok := bytes.Cut(adminPage, []byte("<script>"))
	script, _, closed := bytes.Cut(script, []byte("</script>"))
	if !ok || !closed {
		return adminError(ErrUnavailable)
	}
	digest := sha256.Sum256(script)
	resp := adminResponse(http.StatusOK, adminPage)
	resp.Headers.Set("Content-Type", "text/html; charset=utf-8")
	resp.Headers.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'sha256-"+base64.StdEncoding.EncodeToString(digest[:])+"'")
	return resp
}
