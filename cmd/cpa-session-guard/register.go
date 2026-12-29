package main

import (
	"log"
	"math"
	"os"
	"path/filepath"
	"sync"

	"github.com/GDNDZZK/cpa-session-guard/internal/guard"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	wire "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi/v2"
	api "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
	"gopkg.in/yaml.v3"
)

const (
	rootEnv              = "CPA_SESSION_GUARD_ROOT"
	defaultRoot          = "/CLIProxyAPI/plugins/.session-guard"
	warningFallbackField = "warning_context_fallback"
)

var version = "dev"

var state struct {
	reload  sync.Mutex   // Serialize lifecycle changes without blocking calls during New.
	calls   sync.RWMutex // Drain readers before retiring a guard.
	cfg     guard.Config
	current *guard.Guard
}

type lifecycle struct {
	ConfigYAML    []byte `json:"config_yaml"`
	SchemaVersion uint32 `json:"schema_version"`
}

type registration struct {
	SchemaVersion uint32       `json:"schema_version"`
	Metadata      api.Metadata `json:"metadata"`
	Capabilities  capabilities `json:"capabilities"`
}

type capabilities struct {
	RequestInterceptor                       bool `json:"request_interceptor"`
	RequestInterceptorOmitBodyAfter          bool `json:"request_interceptor_omit_body_after"`
	RequestLifecyclePlugin                   bool `json:"request_lifecycle_plugin"`
	StreamChunkInterceptor                   bool `json:"response_stream_interceptor"`
	StreamChunkOmitRequestBodiesOnHeaderInit bool `json:"stream_chunk_omit_request_bodies_on_header_init"`
	ManagementAPI                            bool `json:"management_api"`
}

func parseConfig(raw []byte) (guard.Config, error) {
	root, set := os.LookupEnv(rootEnv)
	if !set {
		root = defaultRoot
	}
	if !filepath.IsAbs(root) {
		return guard.Config{}, guard.ErrInvalid
	}

	var fields map[string]any
	if yaml.Unmarshal(raw, &fields) != nil {
		return guard.Config{}, guard.ErrInvalid
	}
	cfg := guard.Config{Root: root, WarningContextFallback: guard.DefaultWarningContextFallback}
	for name, value := range fields {
		var ok bool
		switch name {
		case "enabled", "priority", "store": // CPA-owned fields
			continue
		case "active":
			cfg.Active, ok = value.(bool)
		case "audit":
			cfg.Audit, ok = value.(bool)
		case "session_header":
			cfg.SessionHeader, ok = value.(string)
		case warningFallbackField:
			n, valid := value.(int)
			ok = valid && n > 0 && n <= math.MaxInt32
			cfg.WarningContextFallback = int64(n)
		default:
			return guard.Config{}, guard.ErrInvalid
		}
		if !ok {
			return guard.Config{}, guard.ErrInvalid
		}
	}
	return cfg, nil
}

func catalogWindow(host wire.HostClient, model string) (int64, error) {
	var out api.HostModelCatalogResponse
	req := api.HostModelCatalogRequest{Model: model}
	if err := host.Do(pluginabi.MethodHostModelCatalog, req, &out, false); err != nil {
		return 0, err
	}
	if len(out.Models) != 1 || out.Models[0].ID != model {
		return 0, guard.ErrUnavailable
	}

	entry := out.Models[0]
	if entry.MaxContextLength > 0 {
		return entry.MaxContextLength, nil
	}
	if entry.ContextLength > 0 {
		return entry.ContextLength, nil
	}
	return 0, guard.ErrUnavailable
}

func configure(in lifecycle, host wire.HostClient) (registration, error) {
	if in.SchemaVersion != pluginabi.SchemaVersion {
		return registration{}, pluginabi.NewError("invalid_schema", "unsupported RPC schema")
	}
	cfg, err := parseConfig(in.ConfigYAML)
	if err != nil {
		return registration{}, err
	}

	state.reload.Lock()
	defer state.reload.Unlock()
	if state.current == nil || cfg != state.cfg {
		// CPA v8.1.39 binds HostClient to the native instance, not the registration frame.
		next, err := guard.New(cfg, func(model string) (int64, error) {
			return catalogWindow(host, model)
		})
		if err != nil {
			log.Print("cpa-session-guard: initialization failed")
			return registration{}, guard.ErrUnavailable
		}
		replaceGuard(next, cfg)
	}
	return registration{
		SchemaVersion: pluginabi.SchemaVersion,
		Metadata: api.Metadata{
			Name:             "cpa-session-guard",
			Version:          version,
			Author:           "GDNDZZK",
			GitHubRepository: "https://github.com/GDNDZZK/cpa-session-guard",
			ConfigFields: []api.ConfigField{
				{Name: "active", Type: api.ConfigFieldTypeBoolean, Default: false, Description: "Enable protection on trusted single-tenant routes."},
				{Name: "audit", Type: api.ConfigFieldTypeBoolean, Default: false, Description: "Capture original fields and non-authenticating business session IDs in new encrypted snapshots. Off by default."},
				{Name: "session_header", Type: api.ConfigFieldTypeString, Description: "Trusted session header name, required when active."},
				{Name: warningFallbackField, Type: api.ConfigFieldTypeInteger, Default: guard.DefaultWarningContextFallback, Description: "Simulated warning input tokens when the host has no usable model window (1–2147483647)."},
			},
		},
		Capabilities: capabilities{
			RequestInterceptor:                       cfg.Active,
			RequestInterceptorOmitBodyAfter:          cfg.Active,
			RequestLifecyclePlugin:                   cfg.Active,
			StreamChunkInterceptor:                   cfg.Active,
			StreamChunkOmitRequestBodiesOnHeaderInit: cfg.Active,
			ManagementAPI:                            true,
		},
	}, nil
}

// Called with reload held. No new reader can reach the retired instance.
func replaceGuard(next *guard.Guard, cfg guard.Config) {
	state.calls.Lock()
	old := state.current
	state.current, state.cfg = next, cfg
	state.calls.Unlock()

	if old != nil {
		if err := old.Close(); err != nil {
			log.Print("cpa-session-guard: close failed")
		}
	}
}

func shutdown() {
	state.reload.Lock()
	defer state.reload.Unlock()
	replaceGuard(nil, guard.Config{})
}
