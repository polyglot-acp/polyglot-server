package direct

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

const (
	defaultAnthropicBaseURL = "https://api.anthropic.com"
	anthropicAPIVersion     = "2023-06-01"
	defaultAnthropicMaxTok  = 4096
)

// AnthropicProvider calls the official Anthropic Messages REST API (`POST /v1/messages`, stream=true).
type AnthropicProvider struct {
	httpClient *http.Client
	baseURL    string
}

// NewAnthropicProvider constructs a stateless Anthropic Messages adapter.
func NewAnthropicProvider(httpClient *http.Client, baseURL string) *AnthropicProvider {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = defaultAnthropicBaseURL
	}
	return &AnthropicProvider{
		httpClient: httpClient,
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
	}
}

func (p *AnthropicProvider) ID() string           { return ProviderAnthropic }
func (p *AnthropicProvider) DefaultModel() string { return DefaultAnthropicModel }

type anthropicMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthropicRequest struct {
	Model     string             `json:"model"`
	System    string             `json:"system,omitempty"`
	Messages  []anthropicMessage `json:"messages"`
	MaxTokens int                `json:"max_tokens"`
	Stream    bool               `json:"stream"`
}

type anthropicEvent struct {
	Type    string `json:"type"`
	Message *struct {
		Usage struct {
			InputTokens int `json:"input_tokens"`
		} `json:"usage"`
	} `json:"message"`
	Delta *struct {
		Type       string `json:"type"`
		Text       string `json:"text"`
		StopReason string `json:"stop_reason"`
	} `json:"delta"`
	Usage *struct {
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

func (p *AnthropicProvider) StreamTurn(ctx context.Context, req TurnRequest, onDelta DeltaFunc) (out TurnResult, err error) {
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
		"llm.direct.anthropic",
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("llm.provider", ProviderAnthropic),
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
	maxTokens := req.MaxOutputTokens
	if maxTokens <= 0 {
		maxTokens = defaultAnthropicMaxTok
	}

	msgs := make([]anthropicMessage, 0, len(req.Messages))
	for _, m := range req.Messages {
		role := "user"
		if strings.EqualFold(strings.TrimSpace(m.Role), "assistant") {
			role = "assistant"
		}
		msgs = append(msgs, anthropicMessage{Role: role, Content: m.Text})
	}

	payload := anthropicRequest{
		Model:     model,
		System:    strings.TrimSpace(req.SystemPrompt),
		Messages:  msgs,
		MaxTokens: maxTokens,
		Stream:    true,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return TurnResult{}, fmt.Errorf("marshal anthropic request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/messages", bytes.NewReader(bodyBytes))
	if err != nil {
		return TurnResult{}, fmt.Errorf("build anthropic request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-api-key", strings.TrimSpace(req.APIKey))
	httpReq.Header.Set("anthropic-version", anthropicAPIVersion)
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(httpReq.Header))

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return TurnResult{}, fmt.Errorf("anthropic stream request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	span.SetAttributes(attribute.Int("http.response.status_code", resp.StatusCode))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return TurnResult{}, fmt.Errorf("anthropic API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	var fullText strings.Builder
	var finishReason string
	var usage Usage

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64<<10), maxSSETokenBytes)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" {
			continue
		}
		var ev anthropicEvent
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			continue
		}
		switch ev.Type {
		case "message_start":
			if ev.Message != nil {
				usage.InputTokens = ev.Message.Usage.InputTokens
			}
		case "content_block_delta":
			if ev.Delta != nil && ev.Delta.Type == "text_delta" && ev.Delta.Text != "" {
				fullText.WriteString(ev.Delta.Text)
				if onDelta != nil {
					if err := onDelta(ev.Delta.Text); err != nil {
						return TurnResult{}, err
					}
				}
			}
		case "message_delta":
			if ev.Delta != nil && ev.Delta.StopReason != "" {
				finishReason = ev.Delta.StopReason
			}
			if ev.Usage != nil {
				usage.OutputTokens = ev.Usage.OutputTokens
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return TurnResult{}, fmt.Errorf("read anthropic SSE stream: %w", err)
	}
	usage.TotalTokens = usage.InputTokens + usage.OutputTokens

	span.SetAttributes(
		attribute.String("llm.finish_reason", finishReason),
		attribute.Int("llm.usage.input_tokens", usage.InputTokens),
		attribute.Int("llm.usage.output_tokens", usage.OutputTokens),
	)
	return TurnResult{
		ProviderID:   ProviderAnthropic,
		Model:        model,
		Text:         fullText.String(),
		FinishReason: finishReason,
		Usage:        usage,
	}, nil
}
