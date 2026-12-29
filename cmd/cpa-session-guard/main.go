package main

import "C"

import (
	"log"
	"net/http"
	"unsafe"

	"github.com/GDNDZZK/cpa-session-guard/internal/guard"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	wire "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi/v2"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi/v2/native"
	api "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func main() {}

//export cliproxy_plugin_init_v2
func cliproxy_plugin_init_v2(host, plugin unsafe.Pointer) C.int {
	return C.int(native.Init(host, plugin, dispatch, shutdown))
}

func dispatch(call *wire.Call) (result *wire.Result, err error) {
	method := call.Method()
	defer func() {
		if recover() != nil {
			log.Print("cpa-session-guard: callback failed")
			result, err = nil, guard.ErrUnavailable
		}
		// CPA can skip a failed RPC. Send a valid local response instead.
		if err != nil && method == pluginabi.MethodRequestInterceptBefore {
			result, err = &wire.Result{Data: api.RequestInterceptResponse{
				Terminate:       true,
				StatusCode:      http.StatusServiceUnavailable,
				ResponseHeaders: http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}},
				ResponseBody:    []byte(`{"error":{"code":"guard_unavailable"}}`),
			}}, nil
		}
	}()

	switch method {
	case pluginabi.MethodPluginRegister, pluginabi.MethodPluginReconfigure:
		var in lifecycle
		if call.Borrow(&in) != nil {
			return nil, guard.ErrInvalid
		}
		reg, err := configure(in, call.HostClient())
		if err != nil {
			return nil, err
		}
		return &wire.Result{Data: reg}, nil
	case pluginabi.MethodPluginQuiesce:
		return nil, nil
	case pluginabi.MethodManagementRegister:
		var routes struct {
			Routes    []api.ManagementRoute `json:"routes,omitempty"`
			Resources []api.ResourceRoute   `json:"resources,omitempty"`
		}
		routes.Routes, routes.Resources = guard.Routes()
		return &wire.Result{Data: routes}, nil
	case pluginabi.MethodRequestInterceptAfter:
		return &wire.Result{Data: api.RequestInterceptResponse{}}, nil
	}

	state.calls.RLock()
	defer state.calls.RUnlock()
	g := state.current
	if g == nil {
		return nil, guard.ErrUnavailable
	}

	switch method {
	case pluginabi.MethodRequestInterceptBefore:
		return forward(call, g.Before)
	case pluginabi.MethodResponseInterceptStreamChunk:
		return forward(call, g.Chunk)
	case pluginabi.MethodRequestComplete:
		var req api.RequestCompletion
		if call.Borrow(&req) != nil {
			return nil, guard.ErrInvalid
		}
		g.Complete(req)
		return &wire.Result{Data: struct{}{}}, nil
	case pluginabi.MethodManagementHandle:
		return forward(call, g.Handle)
	default:
		return nil, pluginabi.NewError("unknown_method", "unsupported method")
	}
}

func forward[In, Out any](call *wire.Call, handle func(In) Out) (*wire.Result, error) {
	var req In
	if call.Borrow(&req) != nil {
		return nil, guard.ErrInvalid
	}
	return &wire.Result{Data: handle(req)}, nil
}
