package ui

import "embed"

// FS holds embedded HTML templates and static assets compiled into the Droplane binary.
//
//go:embed templates/*.html static/*
var FS embed.FS
