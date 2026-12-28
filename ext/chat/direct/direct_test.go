package direct

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGeminiProviderStreamingAndGrounding(t *testing.T) {
	var seenAPIKey string
	var seenPath string
	var seenTools []map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAPIKey = r.Header.Get("x-goog-api-key")
		seenPath = r.URL.RequestURI()
		var body geminiGenerateRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		seenTools = body.Tools

		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintln(w, `data: {"candidates":[{"content":{"parts":[{"text":"internal thought","thought":true},{"text":"Hello "}]}}]}`)
		_, _ = fmt.Fprintln(w, `data: {"candidates":[{"content":{"parts":[{"text":"world!"}]},"finishReason":"STOP","groundingMetadata":{"groundingChunks":[{"web":{"uri":"https://example.com/news"}}]}}],"usageMetadata":{"promptTokenCount":12,"candidatesTokenCount":4,"totalTokenCount":16}}`)
	}))
	defer srv.Close()

	reg := NewDefaultRegistry(srv.Client())
	var chunks []string
	res, err := reg.StreamTurn(context.Background(), TurnRequest{
		ProviderID:         "google", // alias -> gemini
		APIKey:             "AIza-test-key",
		BaseURL:            srv.URL,
		SystemPrompt:       "Be concise.",
		Messages:           []Message{{Role: "user", Text: "Hi"}},
		EnableGoogleSearch: true,
	}, func(chunk string) error {
		chunks = append(chunks, chunk)
		return nil
	})
	if err != nil {
		t.Fatalf("StreamTurn: %v", err)
	}
	if seenAPIKey != "AIza-test-key" {
		t.Fatalf("x-goog-api-key = %q", seenAPIKey)
	}
	if !strings.Contains(seenPath, "/v1beta/models/"+DefaultGeminiModel+":streamGenerateContent?alt=sse") {
		t.Fatalf("unexpected gemini path: %s", seenPath)
	}
	if len(seenTools) != 1 {
		t.Fatalf("expected google_search tool to be sent, got %+v", seenTools)
	}
	if res.Model != DefaultGeminiModel || res.Text != "Hello world!" || res.FinishReason != "STOP" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(chunks) != 2 || strings.Join(chunks, "") != "Hello world!" {
		t.Fatalf("unexpected chunks: %+v", chunks)
	}
	if res.Usage.TotalTokens != 16 || len(res.GroundingSources) != 1 || res.GroundingSources[0] != "https://example.com/news" {
		t.Fatalf("unexpected usage/grounding: %+v", res)
	}
}

func TestOpenAIProviderStreaming(t *testing.T) {
	var seenAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintln(w, `data: {"choices":[{"delta":{"content":"Hi "}}]}`)
		_, _ = fmt.Fprintln(w, `data: {"choices":[{"delta":{"content":"there"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
		_, _ = fmt.Fprintln(w, `data: [DONE]`)
	}))
	defer srv.Close()

	reg := NewDefaultRegistry(srv.Client())
	res, err := reg.StreamTurn(context.Background(), TurnRequest{
		ProviderID: "openai",
		Model:      "gpt-5-mini",
		APIKey:     "sk-test",
		BaseURL:    srv.URL,
		Messages:   []Message{{Role: "user", Text: "Hello"}},
	}, nil)
	if err != nil {
		t.Fatalf("StreamTurn openai: %v", err)
	}
	if seenAuth != "Bearer sk-test" {
		t.Fatalf("auth = %q", seenAuth)
	}
	if res.Text != "Hi there" || res.FinishReason != "stop" || res.Usage.TotalTokens != 15 {
		t.Fatalf("unexpected openai result: %+v", res)
	}
}

func TestAnthropicProviderStreaming(t *testing.T) {
	var seenKey, seenVer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenKey = r.Header.Get("x-api-key")
		seenVer = r.Header.Get("anthropic-version")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintln(w, `data: {"type":"message_start","message":{"usage":{"input_tokens":9}}}`)
		_, _ = fmt.Fprintln(w, `data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Bon"}}`)
		_, _ = fmt.Fprintln(w, `data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"jour"}}`)
		_, _ = fmt.Fprintln(w, `data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}`)
	}))
	defer srv.Close()

	reg := NewDefaultRegistry(srv.Client())
	res, err := reg.StreamTurn(context.Background(), TurnRequest{
		ProviderID: "claude", // alias -> anthropic
		APIKey:     "sk-ant-test",
		BaseURL:    srv.URL,
		Messages:   []Message{{Role: "user", Text: "Say hi in French"}},
	}, nil)
	if err != nil {
		t.Fatalf("StreamTurn anthropic: %v", err)
	}
	if seenKey != "sk-ant-test" || seenVer != anthropicAPIVersion {
		t.Fatalf("headers key=%q ver=%q", seenKey, seenVer)
	}
	if res.Text != "Bonjour" || res.FinishReason != "end_turn" || res.Usage.InputTokens != 9 || res.Usage.OutputTokens != 3 || res.Usage.TotalTokens != 12 {
		t.Fatalf("unexpected anthropic result: %+v", res)
	}
}

func TestCodexAliasResolvesToOpenAIProvider(t *testing.T) {
	var seenAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintln(w, `data: {"choices":[{"delta":{"content":"codex ok"},"finish_reason":"stop"}]}`)
		_, _ = fmt.Fprintln(w, `data: [DONE]`)
	}))
	defer srv.Close()

	reg := NewDefaultRegistry(srv.Client())
	if got := reg.CanonicalID("codex"); got != ProviderOpenAI {
		t.Fatalf("CanonicalID(codex) = %q, want %q", got, ProviderOpenAI)
	}
	if got := EnvVarForProvider("codex"); got != "OPENAI_API_KEY" {
		t.Fatalf("EnvVarForProvider(codex) = %q, want OPENAI_API_KEY", got)
	}
	res, err := reg.StreamTurn(context.Background(), TurnRequest{
		ProviderID: "codex",
		APIKey:     "sk-codex-test",
		BaseURL:    srv.URL,
		Messages:   []Message{{Role: "user", Text: "ping"}},
	}, nil)
	if err != nil {
		t.Fatalf("StreamTurn(codex): %v", err)
	}
	if seenAuth != "Bearer sk-codex-test" || res.Text != "codex ok" {
		t.Fatalf("unexpected codex turn result: auth=%q res=%+v", seenAuth, res)
	}
}
