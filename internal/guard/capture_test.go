package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	api "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func captureInput(body string) api.RequestInterceptRequest {
	return api.RequestInterceptRequest{
		RequestID: "host-1", SourceFormat: "openai-response", Model: "upstream", RequestedModel: "alias-1(high)",
		Metadata: map[string]any{"request_path": responsesPath},
		Headers:  http.Header{"Session_id": {"tenant-1"}, "Authorization": {"SENTINEL"}},
		Body:     []byte(body),
	}
}

func TestExtract(t *testing.T) {
	const header = "SESSION_ID"
	const body = `{"model":"other","instructions":" A\n界 ","input":[{"role":"developer","content":"not system"}]}`
	r := captureInput(body)
	key, ok := Extract(r, header)
	want := Key{Session: "tenant-1", Model: "alias-1(high)", System: sha256.Sum256([]byte(" A\n界 "))}
	if !ok || key != want {
		t.Fatal("single segment or route fields changed")
	}

	for _, change := range []func(*api.RequestInterceptRequest){
		func(r *api.RequestInterceptRequest) { r.Headers.Set("Session_id", "tenant-2") },
		func(r *api.RequestInterceptRequest) { r.RequestedModel = "Alias-1(high)" },
		func(r *api.RequestInterceptRequest) { r.Body = []byte(strings.Replace(body, " A", "A", 1)) },
		func(r *api.RequestInterceptRequest) { r.Body = []byte(strings.Replace(body, " A", " a", 1)) },
		func(r *api.RequestInterceptRequest) { r.Body = []byte(strings.Replace(body, `\n`, `\r\n`, 1)) },
	} {
		r := captureInput(body)
		change(&r)
		if got, ok := Extract(r, header); !ok || got == key {
			t.Fatal("changed component matched")
		}
	}

	multi := captureInput(`{"instructions":"界","input":[{"type":"message","role":"system","content":[{"type":"input_text","text":"a"},{"type":"input_text","text":" b"}]}]}`)
	chat := captureInput(`{"messages":[{"role":"system","content":[{"type":"text","text":"界"},{"type":"text","text":"a"}]},{"role":"user","content":"u"},{"role":"system","content":" b"}]}`)
	chat.Metadata["request_path"], chat.SourceFormat = chatPath, "openai"
	framed := "\x00\x00\x00\x00\x00\x00\x00\x03界\x00\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x00\x00\x00\x00\x00\x02 b"
	for _, req := range []api.RequestInterceptRequest{multi, chat} {
		if got, ok := Extract(req, header); !ok || got.System != sha256.Sum256([]byte(framed)) {
			t.Fatalf("bad framing: %s", req.SourceFormat)
		}
	}
	chat.Body = []byte(`{"messages":[{"role":"system","content":[{"type":"input_text","text":"a"}]}]}`)
	if _, ok := Extract(chat, header); ok {
		t.Fatal("accepted Responses part on Chat route")
	}

	for name, change := range map[string]func(*api.RequestInterceptRequest){
		"metadata":           func(r *api.RequestInterceptRequest) { r.Metadata = nil },
		"suffix":             func(r *api.RequestInterceptRequest) { r.Metadata["request_path"] = responsesPath + "/compact" },
		"mismatch":           func(r *api.RequestInterceptRequest) { r.SourceFormat = "openai" },
		"after":              func(r *api.RequestInterceptRequest) { r.ToFormat = "codex" },
		"ws":                 func(r *api.RequestInterceptRequest) { r.Metadata["execution_session_id"] = "ws" },
		"callback":           func(r *api.RequestInterceptRequest) { r.Metadata["source"] = "plugin_host_model_callback" },
		"upgrade":            func(r *api.RequestInterceptRequest) { r.Headers.Set("Upgrade", "websocket") },
		"missing":            func(r *api.RequestInterceptRequest) { r.Headers = nil },
		"duplicate":          func(r *api.RequestInterceptRequest) { r.Headers.Add(header, "tenant-1") },
		"case":               func(r *api.RequestInterceptRequest) { r.Headers["session_id"] = []string{"tenant-1"} },
		"joined":             func(r *api.RequestInterceptRequest) { r.Headers.Set(header, "a,b") },
		"space":              func(r *api.RequestInterceptRequest) { r.Headers.Set(header, " a") },
		"model":              func(r *api.RequestInterceptRequest) { r.RequestedModel = "" },
		"session credential": func(r *api.RequestInterceptRequest) { r.Headers.Set(header, "sk-SENTINEL") },
		"session jwt":        func(r *api.RequestInterceptRequest) { r.Headers.Set(header, "eyJabc.xyz.sig") },
		"secret":             func(r *api.RequestInterceptRequest) { r.RequestedModel = "sk-SENTINEL" },
	} {
		r := captureInput(body)
		change(&r)
		if _, ok := Extract(r, header); ok {
			t.Errorf("accepted %s", name)
		}
	}
	for i, malformed := range []string{
		`{"input":[{"role":"developer","content":"x"}]}`, `{"instructions":""}`,
		`{"instructions":"x","input":[{"role":"system","content":null}]}`,
		`{"instructions":"x","input":[{"role":"system","content":[{"type":"input_image"}]}]}`,
		`{"instructions":"x","\u0069nstructions":"y"}`, `{"instructions":"x","meta":{"x":1,"x":2}}`,
		`{"instructions":"\ud800"}`, "{\"instructions\":\"\xff\"}", body + `{}`, body + ` X`,
		`{"instructions":"x","v":` + strings.Repeat("[", maxJSONDepth) + `1` + strings.Repeat("]", maxJSONDepth) + `}`,
	} {
		if _, ok := Extract(captureInput(malformed), header); ok {
			t.Errorf("accepted ambiguous body %d", i)
		}
	}
}

func TestCapture(t *testing.T) {
	const body = `{
		"model":"SENTINEL", "instructions":"public system", "temperature":0.250,
		"timestamp":12,"request_id":"SENTINEL","response":{"text":"SENTINEL"},
		"headers":{"X-Anything":"SENTINEL"},"metadata":{"note":"SENTINEL"},
		"reasoning":{"effort":"high","content":"SENTINEL"},"previous_response_id":"SENTINEL",
		"input":[
			{"role":"developer","content":"public developer"},
			{"type":"reasoning","content":"SENTINEL","encrypted_content":"SENTINEL"},
			{"type":"message","role":"assistant","reasoning_content":"SENTINEL","content":"public history"},
			{"role":"assistant","channel":"analysis","content":"SENTINEL"},
			{"type":"function_call","call_id":"call-1","name":"lookup","arguments":"{\"apiKey\":\"SENTINEL\",\"x\":9007199254740993,\"data2\":\"{\\\"password\\\":\\\"SENTINEL\\\",\\\"ok\\\":true}\"}"},
			{"type":"function_call_output","call_id":"call-1","output":"{\"result\":\"answer\",\"headers\":{\"other\":\"SENTINEL\"},\"auth\":\"SENTINEL\"}"},
			{"type":"function_call","arguments":"{\"a\":1,\"a\":\"SENTINEL\"}"},
			{"role":"user","content":[
				{"type":"input_text","text":"see https://user:SENTINEL@example.invalid/x?id=SENTINEL"},
				{"type":"input_text","text":"Bearer SENTINEL"},
				{"type":"input_text","text":"cookie: SENTINEL"},
				{"type":"input_text","text":"user supplied sk-SENTINEL"},
				{"type":"input_text","text":"X-API-Key=SENTINEL"},
				{"type":"input_text","text":"tenant-1"},
				{"type":"input_image","image_url":"https://example.invalid/SENTINEL"},
				{"type":"input_file","file_id":"SENTINEL"},
				{"type":"input_file","file_data":"data:text/plain;base64,cGxhaW4="},
				{"type":"input_file","file_data":"data:application/json,SENTINEL"},
				{"type":"input_file","file_data":"data:application/pdf;base64,SENTINEL"}
			]}
		],
		"tools":[{"type":"function","name":"lookup","parameters":{"type":"object","properties":{"query":{"type":"string"},"access_token":{"default":"SENTINEL"}}}}]
	}`
	r := captureInput(body)
	r.Stream = true
	k, ok := Extract(r, "Session_id")
	if !ok {
		t.Fatal("invalid fixture")
	}
	turn, err := Capture(r, k, true)
	if err != nil {
		t.Fatal(err)
	}
	if turn.ID != r.RequestID || turn.Endpoint != responsesPath || turn.Key != k || !turn.Stream || string(r.Body) != body {
		t.Fatal("lost identity or changed input")
	}
	request := string(turn.Request)
	for _, want := range []string{"alias-1(high)", "public system", "public developer", "public history", "call-1", "lookup", "query", "9007199254740993", `"ok":true`, "answer", "0.250", "plain", "input_image", "high"} {
		if !strings.Contains(request, want) {
			t.Errorf("missing %s", want)
		}
	}
	if len(turn.Missing) == 0 || len(turn.Redactions) == 0 || len(turn.Refs) < 3 || turn.PreviousRef == "" || turn.Truncated {
		t.Fatal("inaccurate manifest")
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("offset", 3600))
	for _, frame := range []string{
		`{"type":"response.output_text.delta","delta":"SENTINEL"}`,
		`{"choices":[{"delta":{"content":"SENTINEL","reasoning_content":"SENTINEL"}}]}`,
		`{"type":"response.reasoning_text.done","text":"SENTINEL"}`,
		`{"type":"response.output_text.done","text":"visible output","headers":"SENTINEL"}`,
		`{"type":"response.refusal.done","refusal":"password=SENTINEL"}`,
		`{"type":"response.output_text.done","text":"bad","text":"SENTINEL"}`,
		`{"type":"response.failed","response":{"message":"SENTINEL"}}`,
	} {
		turn.Append([]byte(frame), at)
	}
	var output []struct{ Type, Text, At string }
	if err := json.Unmarshal(turn.Output, &output); err != nil || len(output) != 5 || output[2].Text != "visible output" || output[0].At != "2026-01-02T02:04:05Z" || output[4].Type != "response.failed" {
		t.Fatal("invalid public event sequence")
	}
	stored, err := json.Marshal(turn)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"SENTINEL", "example.invalid", "encrypted_content", "reasoning_content", "access_token", "timestamp"} {
		if bytes.Contains(stored, []byte(forbidden)) {
			t.Errorf("retained %s", forbidden)
		}
	}

	disabled, err := Capture(r, k, false)
	if err != nil {
		t.Fatal(err)
	}
	disabled.Append([]byte(`{"type":"response.output_text.done","text":"no"}`), at)
	if disabled.Request != nil || disabled.Output != nil || disabled.PreviousRef != "" || disabled.Missing != nil || disabled.Refs != nil || disabled.Redactions != nil {
		t.Fatal("retained audit data when disabled")
	}

	canonical := func(body string) *Turn {
		t.Helper()
		r := captureInput(body)
		key, ok := Extract(r, "Session_id")
		if !ok {
			t.Fatal("invalid request")
		}
		got, err := Capture(r, key, true)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	t.Run("original", func(t *testing.T) {
		const body = `{
			"instructions":"  Sys\r\n界  ",
			"input":[
				{"role":"system","content":[{"type":"input_text","text":"\tA\n"},{"type":"input_text","text":" b "}]},
				{"role":"developer","content":" Case\n\n"},
				{"role":"user","content":" session_id=tenant-1 "},
				{"role":"assistant","content":"\"quoted\""},
				{"type":"function_call","name":"lookup","arguments":" \n{ \"z\": [1.00, 2], \"a\": \"\\u0041\", \"session_id\": \"tenant-1\" }\t"},
				{"type":"function_call","name":"lookup","arguments":"\"literal\""},
				{"type":"function_call_output","output":" {\"data\":{\"count\":2}} "},
				{"type":"function_call_output","output":" [ { \"result\": \" First \", \"n\":9007199254740993 }, null ]\n"}
			],
			"tools":[{"type":"function","name":"lookup","description":" Look UP\n", "parameters":{"type":"object","properties":{"data":{"type":"string"}}}}]
		}`
		turn := canonical(body)
		want, ok := uniqueObject([]byte(body))
		if !ok {
			t.Fatal("invalid fixture")
		}
		want["model"], want["stream"] = turn.Key.Model, false
		got, ok := uniqueObject(turn.Request)
		if !ok || !reflect.DeepEqual(got, want) || len(turn.Missing) != 0 || len(turn.Redactions) != 0 {
			t.Fatalf("visible fields changed: %s, missing %v", turn.Request, turn.Missing)
		}

		turn.Append([]byte(`{"type":"response.output_text.done","text":"\t{ \"text\": \"tenant-1\" }\r\n"}`), at)
		var events []struct{ Text string }
		if err := json.Unmarshal(turn.Output, &events); err != nil || len(events) != 1 || events[0].Text != "\t{ \"text\": \"tenant-1\" }\r\n" {
			t.Fatal("complete public JSON text changed")
		}
	})
	t.Run("business_text", func(t *testing.T) {
		for _, text := range []string{
			"[INFO] 操作完成",
			"Explain token usage and password policy",
			"See https://docs.example.org/path/basic.html for details.",
		} {
			turn := canonical(`{"instructions":"x","input":"` + text + `"}`)
			if !bytes.Contains(turn.Request, []byte(text)) || len(turn.Missing) != 0 {
				t.Errorf("removed ordinary text: %s", text)
			}
		}
	})
	t.Run("project_nested_arrays", func(t *testing.T) {
		turn := canonical(`{"instructions":"x","input":[{"type":"function_call_output",
			"output":"{\"rows\":[{\"ok\":true,\"headers\":{\"X-Trace\":\"SENTINEL\"}},{\"type\":\"reasoning\",\"text\":\"SENTINEL\"}]}"}]}`)
		if bytes.Contains(turn.Request, []byte("SENTINEL")) || !bytes.Contains(turn.Request, []byte(`"rows":[{"ok":true},null]`)) {
			t.Fatal("unsafe array restored or public siblings lost")
		}
		if len(turn.Missing) == 0 {
			t.Fatal("nested exclusions not reported")
		}
	})
	t.Run("private_channels", func(t *testing.T) {
		root := canonical(`{"channel":"analysis","instructions":"PRIVATE_MARKER"}`)
		input := canonical(`{"instructions":"x","input":[{"type":"function_call_output","output":"{\"channel\":\"analysis\",\"content\":\"PRIVATE_MARKER\"}"}]}`)
		nested := canonical(`{"instructions":"x","input":[{"type":"function_call_output","output":[{"role":"private","text":"PRIVATE_MARKER"}]}]}`)
		done := canonical(`{"instructions":"x"}`)
		done.Append([]byte(`{"type":"response.output_text.done","channel":"analysis","text":"PRIVATE_MARKER"}`), at)
		role := canonical(`{"instructions":"x"}`)
		role.Append([]byte(`{"type":"response.refusal.done","role":"internal","refusal":"PRIVATE_MARKER"}`), at)
		for name, turn := range map[string]*Turn{"root": root, "input": input, "nested": nested, "done": done, "role": role} {
			data, err := json.Marshal(turn)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte("PRIVATE_MARKER")) || len(turn.Missing) == 0 {
				t.Errorf("%s: private content retained or exclusion unreported", name)
			}
		}
	})
	t.Run("sensitive_values", func(t *testing.T) {
		for _, value := range []string{
			`{"key":"Authorization","value":"SENTINEL"}`,
			`{"Name":"Cookie","Value":"SENTINEL"}`,
			`{"type":"attachment","blob":"SENTINEL"}`,
			`{"data":{"api_key":"SENTINEL"}}`,
			`{"data":"SENTINEL"}`,
			`{"message":"[INFO] Authorization: SENTINEL"}`,
			`{"message":"[INFO] {\"password\":\"SENTINEL"}`,
			`{"message":"API key is SENTINEL"}`,
			`{"message":"access_token SENTINEL"}`,
			`{"message":"private key: SENTINEL"}`,
			`{"message":"<analysis>SENTINEL</analysis>"}`,
			`{"x_guard_operator":"SENTINEL"}`,
			`{"message":"X-Trace: SENTINEL"}`,
			`{"message":"analysis: SENTINEL"}`,
			`{"message":"signing_key=SENTINEL"}`,
			`{"message":"https://example.invalid/path?item=SENTINEL"}`,
			`{"message":"https://example.invalid/path#SENTINEL"}`,
			`{"message":"https://user:SENTINEL@example.invalid/path"}`,
			`{"message":"https://example.invalid/%73k-SENTINEL"}`,
			`{"message":"http://example.invalid/SENTINEL"}`,
			`{"message":"password is SENTINEL"}`,
			`{"message":"session_token=SENTINEL"}`,
		} {
			turn := canonical(`{"instructions":"x","input":[{"type":"function_call_output","output":` + value + `}]}`)
			if bytes.Contains(turn.Request, []byte("SENTINEL")) || len(turn.Missing) == 0 {
				t.Errorf("sensitive value retained or not reported: %s", value)
			}
		}
	})
	t.Run("split_and_session", func(t *testing.T) {
		r := captureInput(`{"instructions":"x","input":[
			{"type":"function_call_output","output":"{\"key\":\"api_key\",\"value\":\"PAIR_MARKER\"}"},
			{"role":"user","content":[{"type":"input_text","text":"Authorization: Bearer "},{"type":"input_text","text":"PART_MARKER"}]},
			{"role":"user","content":"ref: room-01"}]}`)
		r.Headers.Set("Session_id", "room-01")
		key, ok := Extract(r, "Session_id")
		if !ok {
			t.Fatal("invalid session fixture")
		}
		turn, err := Capture(r, key, true)
		if err != nil {
			t.Fatal(err)
		}
		turn.Append([]byte(`{"type":"response.output_text.done","text":"id=room-01"}`), at)
		if !bytes.Contains(turn.Request, []byte("ref: room-01")) || !bytes.Contains(turn.Output, []byte("id=room-01")) {
			t.Error("business session removed from visible text")
		}
		if !slices.Contains(turn.Missing, "input[1].content: combined text") {
			t.Error("split exclusion missing from manifest")
		}
		for _, marker := range []string{"PAIR_MARKER", "PART_MARKER"} {
			if bytes.Contains(turn.Request, []byte(marker)) {
				t.Errorf("retained %s in request", marker)
			}
			if bytes.Contains(turn.Output, []byte(marker)) {
				t.Errorf("retained %s in output", marker)
			}
		}
	})
	t.Run("request_limit", func(t *testing.T) {
		turn := canonical(`{"instructions":"x","input":"` + strings.Repeat("a", maxRequest+1) + `"}`)
		if !turn.Truncated || len(turn.Missing) == 0 || !json.Valid(turn.Request) || len(turn.Request) > maxRequest {
			t.Fatal("request overflow was not reported")
		}
	})
	a := canonical(`{"instructions":"x","stop":["a","b"],"id":"a","timestamp":1}`)
	b := canonical(`{"timestamp":2,"id":"b","stop":["a","b"],"instructions":"x"}`)
	c := canonical(`{"instructions":"x","stop":["b","a"]}`)
	if !bytes.Equal(a.Request, b.Request) || bytes.Equal(a.Request, c.Request) {
		t.Fatal("canonicalization changed ordering or retained volatile fields")
	}
	large := strings.Repeat("界", maxOutput/3+1)
	a.Append([]byte(`{"type":"response.output_text.done","text":"`+large+`"}`), at)
	if !a.Truncated || !json.Valid(a.Output) || len(a.Missing) == 0 {
		t.Fatal("output limit not reported")
	}
}
