// Package web embeds the built frontend. Run npm run build in this directory
// to fill dist. An empty dist (just .gitkeep) still compiles.
package web

import "embed"

//go:embed dist/*
var FS embed.FS
