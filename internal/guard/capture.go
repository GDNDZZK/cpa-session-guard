package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	api "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	chatPath      = "/v1/chat/completions"
	responsesPath = "/v1/responses"
	maxJSONBytes  = 16 << 20
	maxJSONNodes  = 1 << 17
	maxJSONDepth  = 64
	maxRequest    = 4 << 20
	maxOutput     = 256 << 10
	maxNotes      = 128
	maxNoteBytes  = 256
	masked        = "[redacted]"
)

var (
	identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_./:()+-]{0,255}$`)
	sessionID  = regexp.MustCompile(`^[\x21-\x2B\x2D-\x7E]{1,512}$`) // No comma-joined values.
)

func Extract(r api.RequestInterceptRequest, header string) (Key, bool) {
	path, _ := r.Metadata["request_path"].(string)
	chat := path == chatPath && r.SourceFormat == "openai"
	responses := path == responsesPath && r.SourceFormat == "openai-response"
	_, websocket := r.Metadata["execution_session_id"]
	internal := r.Metadata["source"] == "plugin_host_model_callback"
	if (!chat && !responses) || websocket || internal || r.ToFormat != "" {
		return Key{}, false
	}

	var session string
	for name, values := range r.Headers {
		if strings.EqualFold(name, "Upgrade") || strings.EqualFold(name, "Sec-WebSocket-Key") {
			return Key{}, false
		}
		if !strings.EqualFold(name, header) {
			continue
		}
		if session != "" || len(values) != 1 || !sessionID.MatchString(values[0]) {
			return Key{}, false
		}
		session = values[0]
	}
	if session == "" || secretText.MatchString(session) || link.MatchString(session) {
		return Key{}, false
	}
	if !identifier.MatchString(r.RequestedModel) || secretText.MatchString(r.RequestedModel) {
		return Key{}, false
	}

	body, ok := uniqueObject(r.Body)
	if !ok {
		return Key{}, false
	}
	parts, ok := systemParts(body, chat)
	if !ok || len(parts) == 0 {
		return Key{}, false
	}
	return Key{Session: session, Model: r.RequestedModel, System: systemDigest(parts)}, true
}

func systemParts(body map[string]any, chat bool) ([]string, bool) {
	var parts []string
	messages, ok := body["messages"].([]any)
	textType := "text"
	if !chat {
		textType = "input_text"
		if instructions, exists := body["instructions"]; exists && !addText(&parts, instructions, textType) {
			return nil, false
		}
		if _, plain := body["input"].(string); plain || body["input"] == nil {
			return parts, true
		}
		messages, ok = body["input"].([]any)
	}
	if !ok {
		return nil, false
	}
	for _, item := range messages {
		message, object := item.(map[string]any)
		role, hasRole := message["role"].(string)
		_, hasType := message["type"].(string)
		if !object || (!hasRole && (chat || !hasType || message["role"] != nil)) {
			return nil, false
		}
		if role != "system" {
			continue
		}
		if kind, exists := message["type"]; exists && kind != "message" {
			return nil, false
		}
		if !addText(&parts, message["content"], textType) {
			return nil, false
		}
	}
	return parts, true
}

func addText(parts *[]string, content any, textType string) bool {
	if text, ok := content.(string); ok && text != "" {
		*parts = append(*parts, text)
		return true
	}
	blocks, ok := content.([]any)
	if !ok || len(blocks) == 0 {
		return false
	}
	for _, block := range blocks {
		part, _ := block.(map[string]any)
		text, _ := part["text"].(string)
		if part["type"] != textType || text == "" {
			return false
		}
		*parts = append(*parts, text)
	}
	return true
}

func systemDigest(parts []string) [32]byte {
	if len(parts) == 1 {
		return sha256.Sum256([]byte(parts[0]))
	}
	var framed []byte
	for _, part := range parts {
		framed = binary.BigEndian.AppendUint64(framed, uint64(len(part)))
		framed = append(framed, part...)
	}
	return sha256.Sum256(framed)
}

func uniqueObject(raw []byte) (map[string]any, bool) {
	v, valid := uniqueJSON(raw)
	obj, ok := v.(map[string]any)
	return obj, valid && ok
}

func uniqueJSON(raw []byte) (any, bool) {
	if len(raw) > maxJSONBytes || !utf8.Valid(raw) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	budget := maxJSONNodes
	v, ok := readValue(d, 0, &budget)
	if !ok {
		return nil, false
	}
	_, err := d.Token()
	return v, err == io.EOF
}

// Decoder.Decode accepts duplicate keys and replaces malformed UTF-16 with U+FFFD.
func readValue(d *json.Decoder, depth int, budget *int) (any, bool) {
	if depth > maxJSONDepth || *budget == 0 {
		return nil, false
	}
	*budget--
	token, err := d.Token()
	if err != nil {
		return nil, false
	}
	switch token {
	case json.Delim('{'):
		obj := map[string]any{}
		for d.More() {
			k, err := d.Token()
			name, ok := k.(string)
			_, duplicate := obj[name]
			if err != nil || !ok || duplicate || strings.ContainsRune(name, utf8.RuneError) {
				return nil, false
			}
			value, ok := readValue(d, depth+1, budget)
			if !ok {
				return nil, false
			}
			obj[name] = value
		}
		end, err := d.Token()
		return obj, err == nil && end == json.Delim('}')
	case json.Delim('['):
		arr := []any{}
		for d.More() {
			value, ok := readValue(d, depth+1, budget)
			if !ok {
				return nil, false
			}
			arr = append(arr, value)
		}
		end, err := d.Token()
		return arr, err == nil && end == json.Delim(']')
	default:
		text, _ := token.(string)
		return token, !strings.ContainsRune(text, utf8.RuneError)
	}
}

func Capture(r api.RequestInterceptRequest, k Key, audit bool) (*Turn, error) {
	if !identifier.MatchString(r.RequestID) || secretText.MatchString(r.RequestID) {
		return nil, ErrInvalid
	}
	k.Session = strings.Clone(k.Session)
	k.Model = strings.Clone(k.Model)
	path, ok := r.Metadata["request_path"].(string)
	if !ok {
		return nil, ErrInvalid
	}
	t := &Turn{ID: strings.Clone(r.RequestID), Endpoint: strings.Clone(path), Key: k, Stream: r.Stream}
	if !audit {
		return t, nil
	}
	body, ok := uniqueObject(r.Body)
	if !ok {
		return nil, ErrInvalid
	}
	request := map[string]any{"model": k.Model, "stream": r.Stream}
	if !publicChannel(body) {
		t.note(&t.Missing, "request: private channel or role")
		body = nil
	}
	for _, field := range slices.Sorted(maps.Keys(body)) {
		v := body[field]
		switch field {
		case "model", "stream", "id", "created", "created_at", "timestamp", "request_id", "response":
			continue
		case "messages", "instructions", "input", "tools", "tool_choice", "functions", "function_call",
			"temperature", "top_p", "top_logprobs", "logprobs", "n", "stop", "seed", "logit_bias",
			"max_tokens", "max_completion_tokens", "max_output_tokens", "max_tool_calls", "parallel_tool_calls",
			"frequency_penalty", "presence_penalty", "response_format", "text", "reasoning_effort", "truncation",
			"service_tier", "modalities", "audio", "stream_options", "verbosity":
			request[field] = redact(field, v, t)
		case "reasoning":
			params, _ := v.(map[string]any)
			switch effort := params["effort"]; effort {
			case "none", "minimal", "low", "medium", "high", "xhigh":
				request["reasoning_effort"] = effort
			}
			t.exclude("reasoning: private fields")
		case "previous_response_id":
			t.PreviousRef = t.reference(field, v)
			request[field] = t.PreviousRef
		default:
			t.note(&t.Missing, "request.*: excluded field")
		}
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxRequest {
		t.Truncated = true
		t.note(&t.Missing, "request: size limit")
		raw = []byte(`{}`)
	}
	t.Request = raw
	t.Output = json.RawMessage(`[]`)
	return t, nil
}

func (t *Turn) note(list *[]string, text string) {
	if slices.Contains(*list, text) {
		return
	}
	if len(*list) == maxNotes || len(text) > maxNoteBytes {
		t.Truncated = true
		return
	}
	*list = append(*list, text)
}

func (t *Turn) reference(path string, v any) string {
	text, ok := v.(string)
	if !ok || text == "" {
		t.note(&t.Missing, path+": invalid reference")
		return masked
	}
	sum := sha256.Sum256([]byte(text))
	ref := "sha256:" + hex.EncodeToString(sum[:])
	t.note(&t.Refs, path+": "+ref)
	return ref
}

var (
	fieldName    = regexp.MustCompile(`^[a-zA-Z0-9_$][a-zA-Z0-9_.$-]{0,63}$`)
	privateField = regexp.MustCompile(`(?i)auth|cookie|header|credential|pass|pwd|secret|token|(?:api|private|access|signing)[_.-]?key|signature|session|` +
		`reasoning|thinking|analysis|encrypted|ciphertext|hidden|internal|chain[_.-]?of[_.-]?thought|guard[_.-]?operator|^key$|^x-|^(?:user-agent|content-type|referer)$`)
	secretText = regexp.MustCompile(`(?i)(?:bearer|basic|access[ _.-]?token|refresh[ _.-]?token)\s+|` +
		`(?:auth(?:orization)?|cookie|headers?|pass(?:word|wd|phrase)?|pwd|secret|token|credential|(?:api|private|access|signing)[ _.-]?key|signature|guard[ _.-]?operator|encrypted[ _.-]?content)["']*(?:\s*[:=]|\s+is\b|\s+(?-i:[A-Z0-9_-]{6,}))|` +
		`(?:\bx-[a-z0-9-]+|user-agent|content-type|referer|analysis|reasoning|thinking)["'\s]*[:=]|<(?:think|reasoning|analysis)|-----BEGIN |` +
		`\b(?:sk-|gh[pousr]_|github_pat_|AKIA|xox[baprs]-|eyJ[A-Za-z0-9_-]+\.)|[A-Za-z0-9_+/=-]{96,}`)
	link    = regexp.MustCompile(`(?i)(?:[a-z][a-z0-9+.-]*://|data:)[^\s<>"']+`)
	logText = regexp.MustCompile(`^\[(?:DEBUG|INFO|WARN|ERROR|TRACE)\]\s+[^\[\]{}"]+$`)
)

func redact(path string, v any, t *Turn) any {
	return t.clean(path, v, 0, path == "logit_bias")
}

func (t *Turn) exclude(reason string) {
	t.note(&t.Redactions, reason)
	t.note(&t.Missing, reason)
}

// Allow plain HTTPS references, never credentials, query strings or encoded payloads.
func plainHTTPS(raw string) bool {
	if strings.ContainsAny(raw, "?#%;=") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

func unsafeLink(text string) bool {
	for _, raw := range link.FindAllString(text, -1) {
		if !plainHTTPS(raw) {
			return true
		}
	}
	return false
}

// A header and its value may occupy separate text parts of the same message.
func (t *Turn) reviewParts(path string, parts []any) {
	var joined strings.Builder
	var indices []int
	for i, part := range parts {
		obj, _ := part.(map[string]any)
		if text, ok := obj["text"].(string); ok {
			indices = append(indices, i)
			joined.WriteString(text)
		}
	}
	if len(indices) < 2 {
		return
	}
	text := joined.String()
	if !secretText.MatchString(text) && !unsafeLink(text) {
		return
	}
	t.exclude(path + ": combined text")
	for _, i := range indices {
		parts[i] = nil
	}
}

// Only tool data and schemas may introduce field names outside the protocol.
func (t *Turn) clean(path string, value any, depth int, open bool) any {
	if depth > maxJSONDepth {
		t.Truncated = true
		t.note(&t.Missing, path+": nesting limit")
		return nil
	}
	switch v := value.(type) {
	case map[string]any:
		return t.project(path, v, depth, open)
	case []any:
		out := slices.Clone(v)
		t.reviewParts(path, out)
		for i, item := range out {
			out[i] = t.clean(path+"["+strconv.Itoa(i)+"]", item, depth+1, open)
		}
		return out
	case string:
		if len(v) > maxRequest {
			t.Truncated = true
			t.note(&t.Missing, path+": text size limit")
			return nil
		}
		text := strings.TrimSpace(v)
		array := strings.HasPrefix(text, "[") && !logText.MatchString(text)
		structured := array || strings.HasPrefix(text, "{") || strings.HasPrefix(text, `"`)
		if structured || strings.HasSuffix(path, ".arguments") {
			inner, ok := uniqueJSON([]byte(text))
			if !ok {
				t.note(&t.Missing, path+": invalid nested JSON")
				return nil
			}
			// Restore the exact string only if projection left every decoded value intact.
			visible := t.clean(path+".*", inner, depth+1, true)
			if reflect.DeepEqual(inner, visible) {
				return v
			}
			return visible
		}
		if secretText.MatchString(v) {
			t.exclude(path + ": sensitive text")
			return masked
		}
		return link.ReplaceAllStringFunc(v, func(raw string) string {
			if plainHTTPS(raw) {
				return raw
			}
			t.exclude(path + ": URL")
			t.reference(path, raw)
			return masked
		})
	default:
		return value
	}
}

func publicChannel(obj map[string]any) bool {
	for field, v := range obj {
		switch strings.ToLower(field) {
		case "channel":
			if v != "final" {
				return false
			}
		case "role":
			switch v {
			case "system", "developer", "user", "assistant", "tool", "function":
			default:
				return false
			}
		}
	}
	return true
}

func visibleType(kind any) bool {
	switch kind {
	case nil, "message", "text", "input_text", "output_text", "refusal", "input_image", "image_url",
		"input_audio", "audio", "file", "input_file", "item_reference", "function", "function_call",
		"function_call_output", "custom", "custom_tool_call", "custom_tool_call_output", "json_object", "json_schema":
		return true
	}
	return false
}

// Dynamic tool results can carry header or credential names as values.
func privateObject(obj map[string]any) bool {
	for field, value := range obj {
		switch strings.ToLower(field) {
		case "name", "key", "type":
			if label, ok := value.(string); ok && privateField.MatchString(label) {
				return true
			}
		}
	}
	return false
}

func (t *Turn) project(path string, obj map[string]any, depth int, open bool) any {
	kind, _ := obj["type"].(string)
	if !publicChannel(obj) {
		t.note(&t.Missing, path+": private channel or role")
		return nil
	}
	if privateObject(obj) {
		t.exclude(path + ": private object")
		return nil
	}
	if (!open && !visibleType(obj["type"])) || kind == "attachment" {
		t.note(&t.Missing, path+": unsupported object")
		return nil
	}
	if kind == "item_reference" {
		return map[string]any{"type": kind, "id": t.reference(path+".id", obj["id"])}
	}
	out := map[string]any{}
	for _, key := range slices.Sorted(maps.Keys(obj)) {
		businessID := strings.EqualFold(key, "session_id") && obj[key] == t.Key.Session
		if !fieldName.MatchString(key) || (privateField.MatchString(key) && !businessID) || secretText.MatchString(key) {
			t.exclude(path + ".*: private or invalid field")
			continue
		}
		child, v := path+"."+key, obj[key]
		switch key {
		case "file_id", "file_url", "url", "server_url", "image_url":
			if _, nested := v.(map[string]any); nested && key == "image_url" {
				out[key] = t.clean(child, v, depth+1, false)
				continue
			}
			out[key] = t.reference(child, v)
			t.note(&t.Missing, child+": content not inspected")
		case "data", "blob", "binary", "file_data", "image_base64", "base64", "b64_json":
			if _, object := v.(map[string]any); open && kind == "" && key == "data" && object {
				out[key] = t.clean(child, v, depth+1, true)
				continue
			}
			out[key] = t.attachment(child, v, depth)
		case "parameters", "arguments", "schema", "output":
			out[key] = t.clean(child, v, depth+1, true)
		case "role", "content", "type", "text", "name", "description", "strict", "function", "tool_calls",
			"tool_call_id", "call_id", "id", "function_call", "refusal", "input", "tools", "mode", "format",
			"detail", "audio", "input_audio", "file", "filename", "json_schema", "verbosity", "voice", "include_usage":
			out[key] = t.clean(child, v, depth+1, open)
		default:
			if !open {
				t.note(&t.Missing, path+".*: excluded field")
				continue
			}
			out[key] = t.clean(path+".*", v, depth+1, true)
		}
	}
	return out
}

// Never fetch a URL. Only inspect explicitly typed, UTF-8 plain text or JSON.
func (t *Turn) attachment(path string, v any, depth int) any {
	data, _ := v.(string)
	prefix, payload, found := strings.Cut(data, ",")
	media, encoded := strings.CutSuffix(prefix, ";base64")
	if found && (media == "data:text/plain" || media == "data:application/json") {
		var err error
		if encoded {
			var b []byte
			b, err = base64.StdEncoding.DecodeString(payload)
			payload = string(b)
		} else {
			payload, err = url.PathUnescape(payload)
		}
		if err == nil && media == "data:application/json" {
			if parsed, ok := uniqueJSON([]byte(payload)); ok {
				return t.clean(path, parsed, depth+1, true)
			}
		} else if err == nil && utf8.ValidString(payload) && !strings.ContainsRune(payload, 0) {
			return t.clean(path, payload, depth+1, true)
		}
	}
	t.note(&t.Missing, path+": opaque attachment")
	return nil
}

func (t *Turn) Append(frame []byte, at time.Time) {
	if t.Request == nil || t.Truncated {
		return
	}
	obj, valid := uniqueObject(frame)
	if !valid {
		t.note(&t.Missing, "output: invalid JSON")
		return
	}
	if !publicChannel(obj) {
		t.note(&t.Missing, "output: private channel or role")
		return
	}
	kind, _ := obj["type"].(string)
	switch kind {
	case "response.output_text.delta", "response.refusal.delta":
		t.note(&t.Missing, "output: unreviewable deltas")
		t.event(kind, "", at)
	case "response.output_text.done":
		t.event(kind, obj["text"], at)
	case "response.refusal.done":
		t.event(kind, obj["refusal"], at)
	case "response.created", "response.completed", "response.failed", "response.incomplete", "error":
		t.event(kind, "", at)
	case "":
		choices, ok := obj["choices"].([]any)
		if !ok {
			t.note(&t.Missing, "output: no choices")
			return
		}
		for _, choice := range choices {
			c, _ := choice.(map[string]any)
			delta, _ := c["delta"].(map[string]any)
			if len(delta) > 0 {
				t.note(&t.Missing, "output: unreviewable deltas")
				t.event("chat.completion.chunk", "", at)
			}
		}
	default:
		t.note(&t.Missing, "output: excluded event")
	}
}

func (t *Turn) event(kind string, value any, at time.Time) {
	text, ok := value.(string)
	if !ok {
		t.note(&t.Missing, "output: invalid text")
		return
	}
	event := map[string]any{"type": kind, "at": at.UTC()}
	if text != "" {
		if visible, ok := redact("output", text, t).(string); ok {
			event["text"] = visible
		} else {
			t.note(&t.Missing, "output: structured text")
		}
	}
	raw, err := json.Marshal(event)
	if err != nil || len(t.Output)+len(raw)+1 > maxOutput {
		t.Truncated = true
		t.note(&t.Missing, "output: invalid or too large")
		return
	}
	t.Output = t.Output[:len(t.Output)-1]
	if len(t.Output) > 1 {
		t.Output = append(t.Output, ',')
	}
	t.Output = append(t.Output, raw...)
	t.Output = append(t.Output, ']')
}
