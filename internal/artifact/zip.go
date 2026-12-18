package artifact

import (
	"archive/zip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// WebExtractResult summarizes a safely extracted static web bundle.
type WebExtractResult struct {
	EntryFile  string
	FileCount  int
	TotalBytes int64
}

// ExtractWebZip safely extracts a static website zip archive into destDir.
// It defends against Zip Slip, symlink escapes, and zip bombs, and automatically
// unwraps a single wrapping top-level directory (e.g. dist/index.html -> index.html).
func ExtractWebZip(zipPath, destDir string, maxBytes int64, maxFiles int) (*WebExtractResult, error) {
	if maxBytes <= 0 {
		maxBytes = 256 << 20 // 256 MiB default
	}
	if maxFiles <= 0 {
		maxFiles = 5000
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("open web zip: %w", err)
	}
	defer zr.Close()

	// Inspect entries first to validate paths and detect a single common root folder.
	type entry struct {
		file    *zip.File
		relPath string
	}
	var entries []entry
	rootDirs := make(map[string]struct{})
	hasRootFile := false

	for _, f := range zr.File {
		raw := strings.ReplaceAll(f.Name, "\\", "/")
		if strings.HasPrefix(raw, "__MACOSX/") || strings.HasSuffix(raw, "/.DS_Store") || raw == ".DS_Store" {
			continue
		}
		if f.FileInfo().Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("archive contains disallowed symlink: %q", f.Name)
		}
		if strings.HasPrefix(raw, "/") {
			return nil, fmt.Errorf("archive contains absolute path: %q", f.Name)
		}
		cleaned := path.Clean(raw)
		if cleaned == "." || cleaned == "" {
			continue
		}
		if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains("/"+cleaned+"/", "/../") {
			return nil, fmt.Errorf("archive contains unsafe path traversal: %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			parts := strings.SplitN(cleaned, "/", 2)
			rootDirs[parts[0]] = struct{}{}
			continue
		}
		if !strings.Contains(cleaned, "/") {
			hasRootFile = true
		} else {
			parts := strings.SplitN(cleaned, "/", 2)
			rootDirs[parts[0]] = struct{}{}
		}
		entries = append(entries, entry{file: f, relPath: cleaned})
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("web zip archive is empty")
	}
	if len(entries) > maxFiles {
		return nil, fmt.Errorf("web zip exceeds max file limit (%d > %d)", len(entries), maxFiles)
	}

	// Unwrap single wrapping folder (e.g. dist/index.html -> index.html).
	stripPrefix := ""
	if !hasRootFile && len(rootDirs) == 1 {
		for k := range rootDirs {
			stripPrefix = k + "/"
		}
	}

	if err := os.MkdirAll(destDir, 0o750); err != nil {
		return nil, fmt.Errorf("create web dest dir: %w", err)
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return nil, err
	}

	var totalBytes int64
	var hasIndexHTML bool
	var firstHTML string

	for _, e := range entries {
		rel := e.relPath
		if stripPrefix != "" {
			rel = strings.TrimPrefix(rel, stripPrefix)
		}
		rel = path.Clean(rel)
		if rel == "." || rel == "" || rel == ".." || strings.HasPrefix(rel, "../") {
			return nil, fmt.Errorf("unsafe extracted path: %q", rel)
		}

		targetPath := filepath.Join(absDest, filepath.FromSlash(rel))
		relCheck, err := filepath.Rel(absDest, targetPath)
		if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("path escape detected: %q", rel)
		}

		if err := os.MkdirAll(filepath.Dir(targetPath), 0o750); err != nil {
			return nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(targetPath), err)
		}

		rc, err := e.file.Open()
		if err != nil {
			return nil, fmt.Errorf("open zip entry %s: %w", e.relPath, err)
		}

		remaining := maxBytes - totalBytes
		if remaining < 0 {
			_ = rc.Close()
			return nil, fmt.Errorf("web zip exceeds max uncompressed size (%d bytes)", maxBytes)
		}

		outFile, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
		if err != nil {
			_ = rc.Close()
			return nil, fmt.Errorf("create file %s: %w", rel, err)
		}

		written, copyErr := io.Copy(outFile, io.LimitReader(rc, remaining+1))
		closeErr := outFile.Close()
		_ = rc.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("extract %s: %w", rel, copyErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close %s: %w", rel, closeErr)
		}
		totalBytes += written
		if totalBytes > maxBytes {
			return nil, fmt.Errorf("web zip exceeds max uncompressed size (%d bytes)", maxBytes)
		}

		if rel == "index.html" {
			hasIndexHTML = true
		}
		if firstHTML == "" && strings.HasSuffix(strings.ToLower(rel), ".html") {
			firstHTML = rel
		}
	}

	entryFile := firstHTML
	if hasIndexHTML {
		entryFile = "index.html"
	}
	if entryFile == "" {
		return nil, fmt.Errorf("web zip does not contain any .html file")
	}

	return &WebExtractResult{
		EntryFile:  entryFile,
		FileCount:  len(entries),
		TotalBytes: totalBytes,
	}, nil
}

// PackDirectoryToZip zips a local web build directory into outZip while skipping
// sensitive dotfiles (.env*, .git) and macOS junk (.DS_Store).
func PackDirectoryToZip(srcDir, outZip string) (int, int64, error) {
	absSrc, err := filepath.Abs(srcDir)
	if err != nil {
		return 0, 0, err
	}
	info, err := os.Stat(absSrc)
	if err != nil {
		return 0, 0, fmt.Errorf("stat source dir: %w", err)
	}
	if !info.IsDir() {
		return 0, 0, fmt.Errorf("%s is not a directory", srcDir)
	}

	f, err := os.Create(outZip)
	if err != nil {
		return 0, 0, fmt.Errorf("create zip: %w", err)
	}
	zw := zip.NewWriter(f)

	var fileCount int
	walkErr := filepath.WalkDir(absSrc, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if name == ".git" || name == "node_modules" || name == "__MACOSX" {
				return filepath.SkipDir
			}
			return nil
		}
		if name == ".DS_Store" || name == ".env" || strings.HasPrefix(name, ".env.") {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}

		rel, err := filepath.Rel(absSrc, p)
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		hdr, err := zip.FileInfoHeader(fi)
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		hdr.Method = zip.Deflate

		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		src, err := os.Open(p)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(w, src)
		_ = src.Close()
		if copyErr != nil {
			return copyErr
		}
		fileCount++
		return nil
	})
	closeZipErr := zw.Close()
	closeFileErr := f.Close()
	if walkErr != nil {
		return 0, 0, walkErr
	}
	if closeZipErr != nil {
		return 0, 0, closeZipErr
	}
	if closeFileErr != nil {
		return 0, 0, closeFileErr
	}
	if fileCount == 0 {
		return 0, 0, fmt.Errorf("source directory %s contains no packable files", srcDir)
	}
	stat, err := os.Stat(outZip)
	if err != nil {
		return fileCount, 0, err
	}
	return fileCount, stat.Size(), nil
}
