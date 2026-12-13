package direct

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

const defaultGeminiBaseURL = "https://generativelanguage.googleapis.com"

// GeminiProvider calls the official Google Gemini Developer REST API
// (`POST /v1beta/models/{model}:streamGenerateContent?alt=sse`) using pure Go net/http.
type GeminiProvider struct {
	httpClient *http.Client
	baseURL    string
}

// NewGeminiProvider constructs a stateless Gemini REST adapter.
func NewGeminiProvider(httpClient *http.Client, baseURL string) *GeminiProvider {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = defaultGeminiBaseURL
	}
	return &GeminiProvider{
		httpClient: httpClient,
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
	}
}

func (p *GeminiProvider) ID() string           { return ProviderGemini }
func (p *GeminiProvider) DefaultModel() string { return DefaultGeminiModel }

type geminiPart struct {
	Text    string `json:"text,omitempty"`
	Thought bool   `json:"thought,omitempty"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiGenerateRequest struct {
	SystemInstruction *geminiContent     `json:"systemInstruction,omitempty"`
	Contents          []geminiContent    `json:"contents"`
	Tools             []map[string]any   `json:"tools,omitempty"`
	GenerationConfig  map[string]any     `json:"generationConfig,omitempty"`
}

type geminiStreamChunk struct {
	Candidates []struct {
		Content struct {
			Parts []geminiPart `json:"parts"`
		} `json:"content"`
		FinishReason      string `json:"finishReason"`
		GroundingMetadata struct {
			GroundingChunks []struct {
				Web *struct {
					URI   string `json:"uri"`
					Title string `json:"title"`
				} `json:"web"`
			} `json:"groundingChunks"`
		} `json:"groundingMetadata"`
	} `json:"candidates"`
	UsageMetadata struct {
		PromptTokenCount     int `json:"promptTokenCount"`
		CandidatesTokenCount int `json:"candidatesTokenCount"`
		TotalTokenCount      int `json:"totalTokenCount"`
	} `json:"usageMetadata"`
}

func (p *GeminiProvider) StreamTurn(ctx context.Context, req TurnRequest, onDelta DeltaFunc) (out TurnResult, err error) {
	base := p.baseURL
	if override := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/"); override != "" {
		base = override
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = p.DefaultModel()
	}

	ctx, span := otel.Tracer("polyglot-server/chat-direct").Start(
		ctx,
		"llm.direct.gemini",
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("llm.provider", ProviderGemini),
			attribute.String("llm.model", model),
			attribute.Bool("llm.stream", true),
			attribute.String("http.request.method", http.MethodPost),
		),
	)
	defer func() {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()

	contents := make([]geminiContent, 0, len(req.Messages))
	for _, m := range req.Messages {
		role := "user"
		if strings.EqualFold(strings.TrimSpace(m.Role), "assistant") || strings.EqualFold(strings.TrimSpace(m.Role), "model") {
			role = "model"
		}
		contents = append(contents, geminiContent{
			Role:  role,
			Parts: []geminiPart{{Text: m.Text}},
		})
	}

	payload := geminiGenerateRequest{
		Contents: contents,
	}
	if sys := strings.TrimSpace(req.SystemPrompt); sys != "" {
		payload.SystemInstruction = &geminiContent{
			Parts: []geminiPart{{Text: sys}},
		}
	}
	if req.EnableGoogleSearch {
		payload.Tools = []map[string]any{
			{"google_search": map[string]any{}},
		}
	}
	if req.MaxOutputTokens > 0 {
		payload.GenerationConfig = map[string]any{
			"maxOutputTokens": req.MaxOutputTokens,
		}
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return TurnResult{}, fmt.Errorf("marshal gemini request: %w", err)
	}

	endpoint := fmt.Sprintf("%s/v1beta/models/%s:streamGenerateContent?alt=sse", base, url.PathEscape(model))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return TurnResult{}, fmt.Errorf("build gemini request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-goog-api-key", strings.TrimSpace(req.APIKey))
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(httpReq.Header))

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return TurnResult{}, fmt.Errorf("gemini stream request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	span.SetAttributes(attribute.Int("http.response.status_code", resp.StatusCode))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return TurnResult{}, fmt.Errorf("gemini API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	var fullText strings.Builder
	var finishReason string
	var usage Usage
	seenSources := make(map[string]struct{})
	var sources []string

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64<<10), maxSSETokenBytes)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" || data == "[DONE]" {
			continue
		}
		var chunk geminiStreamChunk
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			continue
		}
		if chunk.UsageMetadata.TotalTokenCount > 0 {
			usage = Usage{
				InputTokens:  chunk.UsageMetadata.PromptTokenCount,
				OutputTokens: chunk.UsageMetadata.CandidatesTokenCount,
				TotalTokens:  chunk.UsageMetadata.TotalTokenCount,
			}
		}
		for _, cand := range chunk.Candidates {
			if cand.FinishReason != "" {
				finishReason = cand.FinishReason
			}
			for _, gc := range cand.GroundingMetadata.GroundingChunks {
				if gc.Web != nil && strings.TrimSpace(gc.Web.URI) != "" {
					uri := strings.TrimSpace(gc.Web.URI)
					if _, dup := seenSources[uri]; !dup {
						seenSources[uri] = struct{}{}
						sources = append(sources, uri)
					}
				}
			}
			for _, part := range cand.Content.Parts {
				if part.Thought || part.Text == "" {
					continue
				}
				fullText.WriteString(part.Text)
				if onDelta != nil {
					if err := onDelta(part.Text); err != nil {
						return TurnResult{}, err
					}
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return TurnResult{}, fmt.Errorf("read gemini SSE stream: %w", err)
	}

	span.SetAttributes(
		attribute.String("llm.finish_reason", finishReason),
		attribute.Int("llm.usage.input_tokens", usage.InputTokens),
		attribute.Int("llm.usage.output_tokens", usage.OutputTokens),
	)
	return TurnResult{
		ProviderID:       ProviderGemini,
		Model:            model,
		Text:             fullText.String(),
		FinishReason:     finishReason,
		Usage:            usage,
		GroundingSources: sources,
	}, nil
}
