// Package apidocs serves each service's OpenAPI spec and a Swagger UI page.
//
//	GET /openapi.yaml   the embedded spec
//	GET /swagger        Swagger UI (assets from unpkg, pinned) pointed at /openapi.yaml
//
// Each service serves its own spec so "Try it out" calls are same-origin.
package apidocs

import (
	"embed"
	"fmt"
	"net/http"
)

//go:embed *.yaml
var specs embed.FS

const uiVersion = "5.17.14"

const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%[1]s API</title>
<link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@%[2]s/swagger-ui.css">
</head><body><div id="ui"></div>
<script src="https://unpkg.com/swagger-ui-dist@%[2]s/swagger-ui-bundle.js" crossorigin></script>
<script>SwaggerUIBundle({url: "openapi.yaml", dom_id: "#ui", deepLinking: true, tryItOutEnabled: true});</script>
</body></html>`

// Register adds /openapi.yaml and /swagger to mux for the named spec ("fraudsvc" or "detector").
func Register(mux *http.ServeMux, name string) {
	spec, err := specs.ReadFile(name + ".yaml")
	if err != nil {
		panic(err)
	}
	html := fmt.Sprintf(page, name, uiVersion)
	mux.HandleFunc("GET /openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(spec)
	})
	mux.HandleFunc("GET /swagger", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(html))
	})
}
