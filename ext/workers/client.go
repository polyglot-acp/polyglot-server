package workers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/polyglot-acp/polyglot-server/internal/db"
)

const (
	// ModeOutboundWS indicates the launched worker dials back to polyglot-server's /v1/ws
	// using the minted single-user ephemeral node token.
	ModeOutboundWS = "outbound_ws"
	// ModeInboundWS indicates the bridge returns a pre-signed WebSocket endpoint and headers
	// that polyglot-server dials directly.
	ModeInboundWS = "inbound_ws"

	maxBridgeResponseBytes = 1 << 20 // 1 MiB cap on worker-bridge HTTP responses
)

var (
	// ErrBridgeNotConfigured is returned when worker launch is attempted without WORKER_BRIDGE_URL.
	ErrBridgeNotConfigured = errors.New("worker bridge is not configured (set WORKER_BRIDGE_URL / --worker-bridge-url)")
	// ErrWorkerNotFound is returned when looking up or stopping an unknown worker lease.
	ErrWorkerNotFound = errors.New("worker not found")
	// ErrForbidden is returned when a caller attempts to launch/manage a worker outside their authority.
	ErrForbidden = errors.New("forbidden")
)

// EnsureRequest mirrors the vendor-neutral HTTP contract defined in ADR 0001 / ADR 0003:
// POST $WORKER_BRIDGE_URL/v1/workers/ensure.
type EnsureRequest struct {
	WorkerID           string                 `json:"workerId,omitempty"`
	NodeID             string                 `json:"nodeId,omitempty"`
	UserID             string                 `json:"userId"`
	ProfileID          string                 `json:"profileId,omitempty"`
	SessionID          string                 `json:"sessionId"`
	HubWSURL           string                 `json:"hubWsUrl"`
	EphemeralNodeToken string                 `json:"ephemeralNodeToken"`
	CredentialRef      string                 `json:"credentialRef,omitempty"`
	CredentialMode     string                 `json:"credentialMode,omitempty"`
	CapabilityProfile  db.CapabilityPolicy `json:"capabilityProfile"`
}

// EnsureResponse is returned by POST $WORKER_BRIDGE_URL/v1/workers/ensure.
type EnsureResponse struct {
	WorkerID string            `json:"workerId"`
	NodeID   string            `json:"nodeId,omitempty"`
	Mode     string            `json:"mode"`
	WSURL    string            `json:"wsUrl,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
}

// StopRequest mirrors POST $WORKER_BRIDGE_URL/v1/workers/stop.
type StopRequest struct {
	WorkerID string `json:"workerId"`
	Reason   string `json:"reason,omitempty"`
}

// StopResponse mirrors the response from POST $WORKER_BRIDGE_URL/v1/workers/stop.
type StopResponse struct {
	OK bool `json:"ok"`
}

// BridgeClient talks to an external, cloud-provider-specific worker bridge over HTTP.
type BridgeClient struct {
	baseURL    string
	authToken  string
	httpClient *http.Client
}

// NewBridgeClient constructs a BridgeClient targeting baseURL (trailing slashes trimmed).
func NewBridgeClient(baseURL, authToken string, httpClient *http.Client) *BridgeClient {
	client := httpClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &BridgeClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		authToken:  strings.TrimSpace(authToken),
		httpClient: client,
	}
}

// Enabled reports whether a non-empty worker bridge URL is configured.
func (c *BridgeClient) Enabled() bool {
	return c != nil && c.baseURL != ""
}

// Ensure requests the external bridge to start or reuse an isolated worker for req.
func (c *BridgeClient) Ensure(ctx context.Context, req EnsureRequest) (EnsureResponse, error) {
	if !c.Enabled() {
		return EnsureResponse{}, ErrBridgeNotConfigured
	}
	var resp EnsureResponse
	if err := c.postJSON(ctx, "/v1/workers/ensure", req, &resp); err != nil {
		return EnsureResponse{}, err
	}
	if strings.TrimSpace(resp.WorkerID) == "" {
		resp.WorkerID = req.WorkerID
	}
	if strings.TrimSpace(resp.NodeID) == "" {
		resp.NodeID = req.NodeID
	}
	resp.Mode = strings.TrimSpace(resp.Mode)
	if resp.Mode == "" {
		resp.Mode = ModeOutboundWS
	}
	if resp.Mode != ModeOutboundWS && resp.Mode != ModeInboundWS {
		return EnsureResponse{}, fmt.Errorf("worker bridge returned unsupported mode %q", resp.Mode)
	}
	if resp.Mode == ModeInboundWS && strings.TrimSpace(resp.WSURL) == "" {
		return EnsureResponse{}, fmt.Errorf("worker bridge returned inbound_ws mode without wsUrl")
	}
	return resp, nil
}

// Stop requests the external bridge to terminate an active worker.
func (c *BridgeClient) Stop(ctx context.Context, req StopRequest) error {
	if !c.Enabled() {
		return ErrBridgeNotConfigured
	}
	var resp StopResponse
	return c.postJSON(ctx, "/v1/workers/stop", req, &resp)
}

func (c *BridgeClient) postJSON(ctx context.Context, path string, payload any, out any) (err error) {
	ctx, span := otel.Tracer("polyglot-server/workers").Start(
		ctx,
		"workers.bridge"+path,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("http.request.method", http.MethodPost),
			attribute.String("url.path", path),
		),
	)
	defer func() {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal worker bridge request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("build worker bridge request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.authToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(httpReq.Header))

	httpResp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("worker bridge %s: %w", path, err)
	}
	defer func() { _ = httpResp.Body.Close() }()
	span.SetAttributes(attribute.Int("http.response.status_code", httpResp.StatusCode))

	raw, err := io.ReadAll(io.LimitReader(httpResp.Body, maxBridgeResponseBytes))
	if err != nil {
		return fmt.Errorf("read worker bridge %s response: %w", path, err)
	}

	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 256 {
			msg = msg[:256]
		}
		if msg == "" {
			msg = httpResp.Status
		}
		return fmt.Errorf("worker bridge %s returned HTTP %d: %s", path, httpResp.StatusCode, msg)
	}

	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode worker bridge %s response: %w", path, err)
		}
	}
	return nil
}
