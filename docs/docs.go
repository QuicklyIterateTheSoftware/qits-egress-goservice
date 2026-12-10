// Package docs embeds the committed OpenAPI document served at /egress/q/openapi.
package docs

import _ "embed"

// OpenAPI is the committed OpenAPI 3.1.0 specification for qits-egress.
//
//go:embed openapi.yml
var OpenAPI []byte
