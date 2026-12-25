package ui

import (
	"embed"
	"io/fs"
)

//go:embed static/*
var rawStatic embed.FS

// StaticFS returns the embedded static frontend assets rooted at static/.
func StaticFS() fs.FS {
	sub, err := fs.Sub(rawStatic, "static")
	if err != nil {
		panic(err)
	}
	return sub
}
