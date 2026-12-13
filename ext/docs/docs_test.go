package docs

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOpenAPISpecAndDocsRoutes(t *testing.T) {
	t.Parallel()

	spec := string(OpenAPIV1YAML)
	if !strings.HasPrefix(spec, "openapi: 3.1.0") {
		t.Fatalf("expected OpenAPI 3.1.0 header, got prefix: %.32q", spec)
	}

	requiredPaths := []string{
		"/v1/health:",
		"/v1/pair:",
		"/v1/pairing-codes:",
		"/v1/nodes:",
		"/v1/ws:",
		"/v1/me:",
		"/v1/admin/presets:",
		"/v1/admin/roles:",
		"/v1/admin/roles/{id}:",
		"/v1/admin/users:",
		"/v1/admin/users/{id}:",
		"/v1/admin/users/{id}/pairing-codes:",
		"/v1/admin/devices:",
		"/v1/admin/devices/{id}/revoke:",
		"/v1/profiles:",
		"/v1/profiles/{id}:",
		"/v1/profiles/{id}/credentials:",
		"/v1/profiles/{id}/credentials/{providerId}:",
	}
	for _, p := range requiredPaths {
		if !strings.Contains(spec, p) {
			t.Errorf("openapi-v1.yaml missing path %q", p)
		}
	}

	mux := http.NewServeMux()
	RegisterDocsRoutes(mux, "https://hub.example.com")

	for _, yamlPath := range []string{"/openapi.yaml", "/v1/openapi.yaml"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, yamlPath, nil))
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
	mux.ServeHTTP(recDocs, httptest.NewRequest(http.MethodGet, "/docs", nil))
	if recDocs.Code != http.StatusOK {
		t.Fatalf("GET /docs status = %d, want 200", recDocs.Code)
	}
	if !strings.Contains(recDocs.Body.String(), "/openapi.yaml") {
		t.Fatalf("GET /docs HTML should reference /openapi.yaml")
	}
}
