package guard

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"time"

	api "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const jsonMedia = "application/json"

func terminate(status int, media string, body []byte) api.RequestInterceptResponse {
	return api.RequestInterceptResponse{
		Terminate: true, StatusCode: status, ResponseBody: body,
		ResponseHeaders: http.Header{"Content-Type": {media}, "Cache-Control": {"no-store"}},
	}
}

func unavailable() api.RequestInterceptResponse {
	return terminate(http.StatusServiceUnavailable, jsonMedia, []byte(`{"error":{"code":"guard_unavailable"}}`))
}

func reply(t *Turn, s Settings, window int64) api.RequestInterceptResponse {
	switch s.Mode {
	case modeBlock:
		return terminate(http.StatusBadRequest, jsonMedia, []byte(`{"error":{"code":"session_flagged"}}`))
	case modeWarning:
		if s.Warning == "" {
			s.Warning = defaultWarning
		}
		if t.Endpoint == chatPath {
			return chatWarning(t, s.Warning, window)
		}
		return responsesWarning(t, s.Warning, window)
	default:
		return unavailable()
	}
}

type payload map[string]any

func objectReply(p payload) api.RequestInterceptResponse {
	body, err := json.Marshal(p)
	if err != nil {
		return unavailable()
	}
	return terminate(http.StatusOK, jsonMedia, body)
}

func streamReply(events ...payload) api.RequestInterceptResponse {
	var body []byte
	for i, p := range events {
		if name, ok := p["type"].(string); ok {
			p["sequence_number"] = i
			body = append(body, "event: "+name+"\n"...)
		}
		data, err := json.Marshal(p)
		if err != nil {
			return unavailable()
		}
		body = append(body, "data: "...)
		body = append(body, data...)
		body = append(body, '\n', '\n')
	}
	if events[0]["object"] == "chat.completion.chunk" {
		body = append(body, "data: [DONE]\n\n"...)
	}
	return terminate(http.StatusOK, "text/event-stream", body)
}

func chatWarning(t *Turn, text string, window int64) api.RequestInterceptResponse {
	id, created := "chatcmpl-local-"+rand.Text(), time.Now().Unix()
	completion := func(object string, choice payload) payload {
		choices := []payload{}
		if choice != nil {
			choice["index"] = 0
			choices = append(choices, choice)
		}
		return payload{"id": id, "object": object, "created": created, "model": t.Key.Model, "choices": choices}
	}
	message := payload{"role": "assistant", "content": text}
	usage := payload{"prompt_tokens": window, "completion_tokens": 0, "total_tokens": window}
	if !t.Stream {
		final := completion("chat.completion", payload{"message": message, "finish_reason": "stop"})
		final["usage"] = usage
		return objectReply(final)
	}
	final := completion("chat.completion.chunk", nil)
	final["usage"] = usage
	return streamReply(
		completion("chat.completion.chunk", payload{"delta": message, "finish_reason": nil}),
		completion("chat.completion.chunk", payload{"delta": payload{}, "finish_reason": "stop"}),
		final,
	)
}

func responsesWarning(t *Turn, text string, window int64) api.RequestInterceptResponse {
	id, created := "resp_local_"+rand.Text(), time.Now().Unix()
	itemID := "msg_local_" + rand.Text()
	response := func(status string, output []payload) payload {
		return payload{"id": id, "object": "response", "created_at": created, "model": t.Key.Model, "status": status, "output": output}
	}
	message := func(status string, content []payload) payload {
		return payload{"type": "message", "id": itemID, "role": "assistant", "status": status, "content": content}
	}
	part := func(value string) payload {
		return payload{"type": "output_text", "text": value, "annotations": []any{}}
	}
	item := message("completed", []payload{part(text)})
	final := response("completed", []payload{item})
	final["usage"] = payload{"input_tokens": window, "output_tokens": 0, "total_tokens": window}
	if !t.Stream {
		return objectReply(final)
	}
	contentEvent := func(kind, field string, value any) payload {
		return payload{"type": kind, "item_id": itemID, "output_index": 0, "content_index": 0, field: value}
	}
	return streamReply(
		payload{"type": "response.created", "response": response("in_progress", []payload{})},
		payload{"type": "response.output_item.added", "output_index": 0, "item": message("in_progress", []payload{})},
		contentEvent("response.content_part.added", "part", part("")),
		contentEvent("response.output_text.delta", "delta", text),
		contentEvent("response.output_text.done", "text", text),
		contentEvent("response.content_part.done", "part", part(text)),
		payload{"type": "response.output_item.done", "output_index": 0, "item": item},
		payload{"type": "response.completed", "response": final},
	)
}
