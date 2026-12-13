package directllm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	ProviderGemini    = "gemini"
	ProviderOpenAI    = "openai"
	ProviderAnthropic = "anthropic"

	// DefaultGeminiModel uses Gemini 4 Hydrogen for high-quality, cost-effective direct cloud chat.
	DefaultGeminiModel    = "gemini-4-hydrogen"
	DefaultOpenAIModel    = "gpt-5-mini"
	DefaultAnthropicModel = "claude-sonnet-4-6"

	maxSSETokenBytes = 4 << 20 // 4 MiB max single SSE line
)

var (
	// ErrUnsupportedProvider is returned when no stateless HTTP adapter exists for a provider.
	ErrUnsupportedProvider = errors.New("provider is not supported by sandbox-free direct HTTP adapters")
	// ErrMissingAPIKey is returned when a direct turn is attempted without an official api_key.
	ErrMissingAPIKey = errors.New("official provider API key is required for sandbox-free direct execution")
)

// Message represents a single normalized user or assistant turn in a session transcript.
type Message struct {
	Role string `json:"role"` // "user" or "assistant"
	Text string `json:"text"`
}

// Usage captures normalized token counts reported by the upstream provider.
type Usage struct {
	InputTokens  int `json:"inputTokens,omitempty"`
	OutputTokens int `json:"outputTokens,omitempty"`
	TotalTokens  int `json:"totalTokens,omitempty"`
}

// TurnRequest defines a single stateless HTTPS streaming turn to an official provider REST API.
type TurnRequest struct {
	ProviderID         string
	Model              string
	APIKey             string
	BaseURL            string
	SystemPrompt       string
	Messages           []Message
	EnableGoogleSearch bool
	MaxOutputTokens    int
}

// TurnResult summarizes the completed assistant turn and optional citations.
type TurnResult struct {
	ProviderID       string   `json:"providerId"`
	Model            string   `json:"model"`
	Text             string   `json:"text"`
	FinishReason     string   `json:"finishReason,omitempty"`
	Usage            Usage    `json:"usage,omitempty"`
	GroundingSources []string `json:"groundingSources,omitempty"`
}

// DeltaFunc receives incremental assistant text chunks as they arrive over SSE.
type DeltaFunc func(chunk string) error

// Provider implements stateless HTTPS SSE chat execution for one official REST API family.
type Provider interface {
	ID() string
	DefaultModel() string
	StreamTurn(ctx context.Context, req TurnRequest, onDelta DeltaFunc) (TurnResult, error)
}

// Registry maps canonical provider IDs and common aliases to stateless direct HTTP adapters.
type Registry struct {
	providers map[string]Provider
	aliases   map[string]string
}

// NewDefaultRegistry creates a Registry pre-populated with official Gemini, OpenAI, and Anthropic adapters.
func NewDefaultRegistry(httpClient *http.Client) *Registry {
	client := httpClient
	if client == nil {
		client = &http.Client{Timeout: 120 * time.Second}
	}
	r := &Registry{
		providers: make(map[string]Provider),
		aliases: map[string]string{
			"google":            ProviderGemini,
			"google-gemini":     ProviderGemini,
			"gemini-api":        ProviderGemini,
			"openai-compatible": ProviderOpenAI,
			"claude":            ProviderAnthropic,
		},
	}
	r.Register(NewGeminiProvider(client, ""))
	r.Register(NewOpenAIProvider(client, ""))
	r.Register(NewAnthropicProvider(client, ""))
	return r
}

// Register adds or replaces a Provider adapter in r.
func (r *Registry) Register(p Provider) {
	if p == nil {
		return
	}
	r.providers[strings.ToLower(strings.TrimSpace(p.ID()))] = p
}

// CanonicalID normalizes provider aliases (e.g. "google" -> "gemini", "claude" -> "anthropic").
func (r *Registry) CanonicalID(providerID string) string {
	norm := strings.ToLower(strings.TrimSpace(providerID))
	if r != nil {
		if target, ok := r.aliases[norm]; ok {
			return target
		}
	}
	return norm
}

// Resolve returns the stateless HTTP Provider for providerID if supported.
func (r *Registry) Resolve(providerID string) (Provider, bool) {
	if r == nil {
		return nil, false
	}
	canon := r.CanonicalID(providerID)
	p, ok := r.providers[canon]
	return p, ok
}

// Supports reports whether providerID can run on the sandbox-free direct HTTP track.
func (r *Registry) Supports(providerID string) bool {
	_, ok := r.Resolve(providerID)
	return ok
}

// SupportedProviders returns sorted canonical provider IDs registered in r.
func (r *Registry) SupportedProviders() []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.providers))
	for id := range r.providers {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// EnvVarForProvider returns the standard official API key environment variable name for a provider
// when hydrating an isolated worker from a direct session.
func EnvVarForProvider(providerID string) string {
	switch strings.ToLower(strings.TrimSpace(providerID)) {
	case ProviderGemini, "google", "google-gemini", "gemini-api":
		return "GEMINI_API_KEY"
	case ProviderOpenAI, "openai-compatible", "codex":
		return "OPENAI_API_KEY"
	case ProviderAnthropic, "claude":
		return "ANTHROPIC_API_KEY"
	case "grok", "xai":
		return "XAI_API_KEY"
	default:
		return ""
	}
}

// StreamTurn validates req and dispatches it to the matching stateless HTTP Provider.
func (r *Registry) StreamTurn(ctx context.Context, req TurnRequest, onDelta DeltaFunc) (TurnResult, error) {
	p, ok := r.Resolve(req.ProviderID)
	if !ok {
		return TurnResult{}, fmt.Errorf("%w: %q", ErrUnsupportedProvider, req.ProviderID)
	}
	if strings.TrimSpace(req.APIKey) == "" {
		return TurnResult{}, ErrMissingAPIKey
	}
	if len(req.Messages) == 0 {
		return TurnResult{}, fmt.Errorf("at least one message is required")
	}
	if strings.TrimSpace(req.Model) == "" {
		req.Model = p.DefaultModel()
	}
	return p.StreamTurn(ctx, req, onDelta)
}
