package docs

import (
	"bytes"
	_ "embed"
	"net/http"
	"strings"
)

//go:embed openapi-v1.yaml
var OpenAPIV1YAML []byte

// TODO: Replace this lightweight Swagger UI shell with a custom Polyglot-flavored docs HTML page
// once the Phase 3 web design system is finalized.
const swaggerDocsHTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Polyglot Server API Docs</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css" />
  <style>
    body { margin: 0; background: #fafafa; }
  </style>
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
    window.addEventListener("load", function () {
      window.SwaggerUIBundle({
        url: "/openapi.yaml",
        dom_id: "#swagger-ui",
        deepLinking: true,
        persistAuthorization: true
      });
    });
  </script>
</body>
</html>
`

// RenderOpenAPIV1YAML returns the embedded OpenAPI 3.1 YAML, optionally overriding the
// default server URL ("/") with apiBaseURL (e.g. "https://hub.example.com") so docs
// hosted on a separate subdomain (docs.example.com) target the Hub origin automatically.
func RenderOpenAPIV1YAML(apiBaseURL string) []byte {
	trimmed := strings.TrimRight(strings.TrimSpace(apiBaseURL), "/")
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n \t'\"") {
		return OpenAPIV1YAML
	}
	if !strings.HasPrefix(trimmed, "https://") && !strings.HasPrefix(trimmed, "http://") {
		return OpenAPIV1YAML
	}
	if bytes.Contains(OpenAPIV1YAML, []byte("  - url: /\r\n")) {
		return bytes.Replace(
			OpenAPIV1YAML,
			[]byte("  - url: /\r\n"),
			[]byte("  - url: "+trimmed+"\r\n"),
			1,
		)
	}
	return bytes.Replace(
		OpenAPIV1YAML,
		[]byte("  - url: /\n"),
		[]byte("  - url: "+trimmed+"\n"),
		1,
	)
}

// RegisterDocsRoutes mounts the embedded OpenAPI 3.1 YAML spec and interactive Swagger UI shell.
func RegisterDocsRoutes(mux interface {
	HandleFunc(string, func(http.ResponseWriter, *http.Request))
}, apiBaseURL string) {
	yamlPayload := RenderOpenAPIV1YAML(apiBaseURL)
	serveYAML := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(yamlPayload)
	}
	serveHTML := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(swaggerDocsHTML))
	}

	mux.HandleFunc("GET /openapi.yaml", serveYAML)
	mux.HandleFunc("GET /v1/openapi.yaml", serveYAML)
	mux.HandleFunc("GET /docs", serveHTML)
}

// ParseOpenAPIPaths extracts all documented paths and their uppercase HTTP methods
// from the top-level `paths:` section of an OpenAPI YAML document.
func ParseOpenAPIPaths(spec []byte) map[string][]string {
	out := make(map[string][]string)
	inPaths := false
	currentPath := ""
	lines := strings.Split(strings.ReplaceAll(string(spec), "\r\n", "\n"), "\n")
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if indent == 0 {
			inPaths = trimmed == "paths:"
			currentPath = ""
			continue
		}
		if !inPaths {
			continue
		}
		if indent == 2 && strings.HasPrefix(trimmed, "/") && strings.HasSuffix(trimmed, ":") {
			currentPath = strings.TrimSuffix(trimmed, ":")
			if _, exists := out[currentPath]; !exists {
				out[currentPath] = nil
			}
			continue
		}
		if indent == 4 && currentPath != "" && strings.HasSuffix(trimmed, ":") {
			method := strings.ToUpper(strings.TrimSuffix(trimmed, ":"))
			switch method {
			case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
				out[currentPath] = append(out[currentPath], method)
			}
		}
	}
	return out
}
