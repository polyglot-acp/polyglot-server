package api

import (
	_ "embed"
	"net/http"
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

// RegisterDocsRoutes mounts the embedded OpenAPI 3.1 YAML spec and interactive Swagger UI shell.
func RegisterDocsRoutes(mux *http.ServeMux) {
	serveYAML := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(OpenAPIV1YAML)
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
