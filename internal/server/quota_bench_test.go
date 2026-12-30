package server

import (
	"archive/zip"
	"bytes"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// BenchmarkQuotaWebUpload includes admission, multipart streaming, extraction
// and commit with 30,000 existing files. Use -benchtime=1x for a cold run.
func BenchmarkQuotaWebUpload(b *testing.B) {
	const payload = 8 << 20
	cfg := Config{
		DataDir: b.TempDir(), BaseURL: "https://drop.example.com",
		AdminToken: "quota-benchmark-0123456789-abcdef",
		DefaultTTL: 24 * time.Hour, MaxStorageBytes: 15 << 30, MinFreeDiskBytes: 256 << 20,
		MaxReleasesPerApp: 2,
	}
	s, err := New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = s.Close() })
	for i := range 100 {
		dir := filepath.Join(cfg.DataDir, "artifacts", fmt.Sprintf("existing-%03d", i), "web")
		if err := os.MkdirAll(dir, 0700); err != nil {
			b.Fatal(err)
		}
		for j := range 300 {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("file-%03d.js", j)), []byte("x"), 0600); err != nil {
				b.Fatal(err)
			}
		}
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range map[string]string{"app": "benchmark", "kind": "web", "silent": "true"} {
		if err := mw.WriteField(k, v); err != nil {
			b.Fatal(err)
		}
	}
	part, err := mw.CreateFormFile("file", "site.zip")
	if err != nil {
		b.Fatal(err)
	}
	zw := zip.NewWriter(part)
	dest, err := zw.CreateHeader(&zip.FileHeader{Name: "index.html", Method: zip.Store})
	if err != nil {
		b.Fatal(err)
	}
	if _, err = dest.Write(make([]byte, payload)); err != nil {
		b.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		b.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		b.Fatal(err)
	}
	for _, mode := range []string{"chunked", "fixed"} {
		b.Run(mode, func(b *testing.B) {
			b.SetBytes(payload)
			b.ReportAllocs()
			for b.Loop() {
				req := httptest.NewRequest(http.MethodPost, "/api/v1/releases", bytes.NewReader(body.Bytes()))
				if mode == "chunked" {
					req.ContentLength = -1
					req.TransferEncoding = []string{"chunked"}
				}
				req.Header.Set("Content-Type", mw.FormDataContentType())
				req.Header.Set("Authorization", "Bearer "+cfg.AdminToken)
				rec := httptest.NewRecorder()
				s.ServeHTTP(rec, req)
				if rec.Code != http.StatusCreated {
					b.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
				}
			}
		})
	}
}
