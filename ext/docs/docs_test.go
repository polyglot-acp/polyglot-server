package docs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/polyglot-acp/polyglot-server/ext/chat"
	"github.com/polyglot-acp/polyglot-server/ext/chat/direct"
	"github.com/polyglot-acp/polyglot-server/ext/credentials"
	"github.com/polyglot-acp/polyglot-server/ext/workers"
	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/db"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
)

type recordingMux struct {
	*http.ServeMux
	patterns []string
}

func newRecordingMux() *recordingMux {
	return &recordingMux{ServeMux: http.NewServeMux()}
}

func (m *recordingMux) Handle(pattern string, handler http.Handler) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.Handle(pattern, handler)
}

func (m *recordingMux) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.HandleFunc(pattern, handler)
}

func splitServeMuxPattern(pattern string) (method, path string) {
	if m, p, ok := strings.Cut(strings.TrimSpace(pattern), " "); ok {
		return strings.ToUpper(strings.TrimSpace(m)), strings.TrimSpace(p)
	}
	return "", strings.TrimSpace(pattern)
}

func TestOpenAPISpecAlignedWithMountedServeMuxRoutes(t *testing.T) {
	t.Parallel()

	spec := string(OpenAPIV1YAML)
	if !strings.HasPrefix(spec, "openapi: 3.1.0") {
		t.Fatalf("expected OpenAPI 3.1.0 header, got prefix: %.32q", spec)
	}

	specPaths := ParseOpenAPIPaths(OpenAPIV1YAML)
	if len(specPaths) == 0 {
		t.Fatalf("ParseOpenAPIPaths returned empty map")
	}

	backend, err := db.OpenSQLite(context.Background(), ":memory:", db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("db.OpenSQLite() error = %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })

	authStore, err := auth.OpenWithBackend(backend)
	if err != nil {
		t.Fatalf("auth.OpenWithBackend() error = %v", err)
	}
	h := hub.New()
	t.Cleanup(h.Close)

	credsSvc, err := credentials.New(credentials.Deps{AuthStore: authStore})
	if err != nil {
		t.Fatalf("credentials.New() error = %v", err)
	}
	adminHandler, err := auth.NewAdminHandler(authStore, credsSvc.VaultConfigured)
	if err != nil {
		t.Fatalf("auth.NewAdminHandler() error = %v", err)
	}
	workerMgr := workers.NewManager(workers.ManagerConfig{}, authStore, h)
	t.Cleanup(workerMgr.Close)
	workerHandler := workers.NewHandler(workerMgr, authStore)

	chatMgr, err := chat.NewManager(chat.Deps{
		SQLDB:  backend.SQLDB(),
		Direct: direct.NewDefaultRegistry(nil),
		Hub:    h,
	})
	if err != nil {
		t.Fatalf("chat.NewManager() error = %v", err)
	}
	chatHandler := chat.NewHandler(chatMgr, authStore)

	requireAuth := auth.RequireBearer(authStore)
	recMux := newRecordingMux()
	RegisterDocsRoutes(recMux, "https://hub.example.com")
	adminHandler.RegisterRoutes(recMux, requireAuth)
	credsSvc.RegisterRoutes(recMux, requireAuth)
	workerHandler.RegisterRoutes(recMux, requireAuth)
	chatHandler.RegisterRoutes(recMux, requireAuth)

	// Hub-owned node binary/file endpoints registered on the production ServeMux.
	recMux.Handle("PUT /v1/nodes/{nodeId}/transfers/{transferId}/chunks", requireAuth(http.HandlerFunc(h.ServeNodeTransferChunkUpload)))
	recMux.Handle("GET /v1/nodes/{nodeId}/files/raw", requireAuth(http.HandlerFunc(h.ServeNodeFileRawDownload)))
	recMux.Handle("PUT /v1/nodes/{nodeId}/file-streams/{streamId}", auth.RequireBearerOrWorker(authStore)(http.HandlerFunc(h.ServeNodeFileStreamUpload)))

	for _, pattern := range recMux.patterns {
		method, path := splitServeMuxPattern(pattern)
		if !strings.HasPrefix(path, "/v1/") || path == "/v1/openapi.yaml" {
			continue
		}
		methods, ok := specPaths[path]
		if !ok {
			t.Errorf("ServeMux route %q missing from openapi-v1.yaml", pattern)
			continue
		}
		if method != "" && !slices.Contains(methods, method) {
			t.Errorf("ServeMux route %q method %s missing from openapi-v1.yaml path %q (have %v)", pattern, method, path, methods)
		}
	}

	for _, yamlPath := range []string{"/openapi.yaml", "/v1/openapi.yaml"} {
		rec := httptest.NewRecorder()
		recMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, yamlPath, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", yamlPath, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), "application/yaml") {
			t.Fatalf("GET %s unexpected content-type: %q", yamlPath, rec.Header().Get("Content-Type"))
		}
		if !strings.Contains(rec.Body.String(), "  - url: https://hub.example.com") {
			t.Fatalf("GET %s expected overridden server url", yamlPath)
		}
	}

	recDocs := httptest.NewRecorder()
	recMux.ServeHTTP(recDocs, httptest.NewRequest(http.MethodGet, "/docs", nil))
	if recDocs.Code != http.StatusOK {
		t.Fatalf("GET /docs status = %d, want 200", recDocs.Code)
	}
	if !strings.Contains(recDocs.Body.String(), "/openapi.yaml") {
		t.Fatalf("GET /docs HTML should reference /openapi.yaml")
	}
}
