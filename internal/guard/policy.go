package guard

import (
	"encoding/json"
	"net/http"
	"strconv"
)

const (
	lifecycleSource = "lifecycle"
	streamSource    = "sse"
	maxFrameBytes   = 256 << 10
)

func policy(raw []byte, status int, source string) (Failure, bool) {
	if len(raw) > maxFrameBytes {
		return Failure{}, false
	}
	obj, ok := uniqueObject(raw)
	if !ok {
		return Failure{}, false
	}
	return policyObject(obj, status, source)
}

func failureStatus(status int) bool {
	return status >= http.StatusBadRequest && status < 600 && status != http.StatusTooManyRequests && status != http.StatusUnauthorized
}

func policyObject(obj map[string]any, status int, source string) (Failure, bool) {
	if source == streamSource && status == http.StatusOK {
		status = 0 // SSE transport status is not a failure status.
	}
	if !failureStatus(status) && !(source == streamSource && status == 0) {
		return Failure{}, false
	}
	for name := range obj {
		switch name {
		case "type", "error", "response", "code", "message", "param", "error_type", "status", "status_code", "sequence_number", "event_id", "request_id":
		default:
			return Failure{}, false
		}
	}

	// Codex maps both HTTP errors and terminal stream failures to error.code
	// before completion. Keep only the observed field path, never the message.
	detail := `{"field":"error.code"}`
	errObj, _ := obj["error"].(map[string]any)
	resp, _ := obj["response"].(map[string]any)
	kind, typed := obj["type"]
	_, topCode := obj["code"]
	_, topError := obj["error"]
	_, hasResponse := obj["response"]
	switch {
	case source != streamSource:
		if typed || hasResponse || topCode {
			return Failure{}, false
		}
	case kind == "error":
		if hasResponse || topCode == topError {
			return Failure{}, false
		}
		if topCode {
			errObj = obj
			detail = `{"field":"code"}`
		}
	case kind == "response.failed":
		if topError || topCode || resp["code"] != nil {
			return Failure{}, false
		}
		if state, exists := resp["status"]; exists && state != "failed" {
			return Failure{}, false
		}
		errObj, _ = resp["error"].(map[string]any)
		detail = `{"field":"response.error.code"}`
	default:
		return Failure{}, false
	}

	code, _ := errObj["code"].(string)
	switch code {
	case "cyber_policy", "cyber_policy_violation", "bio_policy", "misalignment_policy_violation", "content_policy_violation", "image_content_policy_violation":
	default:
		return Failure{}, false
	}
	for _, typ := range []any{obj["error_type"], resp["error_type"], errObj["error_type"], errObj["type"]} {
		switch typ {
		case nil, "error", "invalid_request", "invalid_request_error", "bad_request_error", "image_generation_user_error", "policy_violation", code:
		default:
			return Failure{}, false
		}
	}
	for _, field := range []any{obj["status"], obj["status_code"], resp["status_code"], errObj["status"], errObj["status_code"]} {
		if field == nil {
			continue
		}
		n, ok := field.(json.Number)
		value, err := strconv.Atoi(n.String())
		if !ok || err != nil || !failureStatus(value) || (status != 0 && status != value) {
			return Failure{}, false
		}
		status = value
	}
	return Failure{Code: code, Source: source, Status: status, Detail: json.RawMessage(detail)}, true
}
