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
	return ExtractWebZipWithBudget(zipPath, destDir, maxBytes, maxFiles, nil)
}

type preWriteBudgetWriter struct {
	dst         io.Writer
	beforeWrite func(int64) error
}

func (w *preWriteBudgetWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if w.beforeWrite != nil {
		if err := w.beforeWrite(int64(len(p))); err != nil {
			return 0, err
		}
	}
	return w.dst.Write(p)
}

// ExtractWebZipWithBudget safely extracts a static website zip archive into destDir using os.OpenRoot,
// calling beforeWrite(chunkBytes) BEFORE each chunk is written to disk so global storage quotas
// can abort extraction before peak disk usage exceeds budget.
func ExtractWebZipWithBudget(zipPath, destDir string, maxBytes int64, maxFiles int, beforeWrite func(int64) error) (*WebExtractResult, error) {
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

	// Enforce safe boundary using os.Root so extraction can never escape destDir.
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		return nil, fmt.Errorf("create web dest dir: %w", err)
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return nil, fmt.Errorf("open web dest root: %w", err)
	}
	defer root.Close()

	var totalBytes int64
	var hasIndexHTML bool
	var firstHTML string

	for _, e := range entries {
		rel := e.relPath
		if stripPrefix != "" {
			rel = strings.TrimPrefix(rel, stripPrefix)
		}
		rel = path.Clean(rel)
		if rel == "." || rel == "" || rel == ".." || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "/") {
			return nil, fmt.Errorf("unsafe extracted path: %q", rel)
		}

		if dir := path.Dir(rel); dir != "." && dir != "" {
			if err := mkdirAllWebRoot(root, dir); err != nil {
				return nil, fmt.Errorf("mkdir %s: %w", dir, err)
			}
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

		outFile, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
		if err != nil {
			_ = rc.Close()
			return nil, fmt.Errorf("create file %s: %w", rel, err)
		}

		var dstWriter io.Writer = outFile
		if beforeWrite != nil {
			dstWriter = &preWriteBudgetWriter{dst: outFile, beforeWrite: beforeWrite}
		}
		written, copyErr := io.Copy(dstWriter, io.LimitReader(rc, remaining+1))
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

func mkdirAllWebRoot(root *os.Root, relSlash string) error {
	parts := strings.Split(path.Clean(relSlash), "/")
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return fmt.Errorf("unsafe dir path %q", relSlash)
		}
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		if err := root.Mkdir(cur, 0o750); err != nil {
			if fi, statErr := root.Lstat(cur); statErr == nil && fi.IsDir() {
				continue
			}
			return err
		}
	}
	return nil
}

// IsSensitiveWebDir reports whether a directory name should never be published as static web content.
func IsSensitiveWebDir(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == ".well-known" {
		return false
	}
	if strings.HasPrefix(lower, ".") && lower != "." {
		return true
	}
	switch lower {
	case "node_modules", "__macosx", "venv", ".venv":
		return true
	}
	return false
}

// IsSensitiveWebFile reports whether a filename looks like a secret, credential, key, or database file.
func IsSensitiveWebFile(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	if lower == ".ds_store" || lower == ".env" || strings.HasPrefix(lower, ".env.") || strings.HasSuffix(lower, ".env") {
		return true
	}
	switch lower {
	case ".npmrc", ".pypirc", ".netrc", ".git-credentials", ".htpasswd", ".htaccess",
		".droplane.yaml", ".droplane.yml", "droplane.yaml", "droplane.yml",
		"config.toml", "secrets.json", "secrets.yaml", "secrets.yml",
		"credentials.json", "service-account.json", "kubeconfig",
		"terraform.tfstate", "terraform.tfstate.backup",
		"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa":
		return true
	}
	for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".p8", ".jks", ".keystore", ".mobileprovision", ".tfvars", ".kdbx", ".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

// WebZipInspection summarizes files and sensitive-path checks for an existing web .zip archive.
type WebZipInspection struct {
	Files          []string
	SensitivePaths []string
}

// InspectWebZip validates an existing web .zip before upload, rejecting symlinks/path traversal
// and flagging any sensitive paths (e.g. .env, .git, keys, certs, databases).
func InspectWebZip(zipPath string) (*WebZipInspection, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("open web zip: %w", err)
	}
	defer zr.Close()

	res := &WebZipInspection{}
	for _, f := range zr.File {
		raw := strings.ReplaceAll(f.Name, "\\", "/")
		if strings.HasPrefix(raw, "__MACOSX/") || strings.HasSuffix(raw, "/.DS_Store") || raw == ".DS_Store" {
			continue
		}
		if f.FileInfo().Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("web zip contains disallowed symlink: %q", f.Name)
		}
		if strings.HasPrefix(raw, "/") {
			return nil, fmt.Errorf("web zip contains absolute path: %q", f.Name)
		}
		cleaned := path.Clean(raw)
		if cleaned == "." || cleaned == "" {
			continue
		}
		if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains("/"+cleaned+"/", "/../") {
			return nil, fmt.Errorf("web zip contains unsafe path traversal: %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			continue
		}
		res.Files = append(res.Files, cleaned)
		parts := strings.Split(cleaned, "/")
		sensitive := false
		for i, seg := range parts {
			if i < len(parts)-1 && IsSensitiveWebDir(seg) {
				sensitive = true
				break
			}
			if i == len(parts)-1 && IsSensitiveWebFile(seg) {
				sensitive = true
				break
			}
		}
		if sensitive {
			res.SensitivePaths = append(res.SensitivePaths, cleaned)
		}
	}
	if len(res.Files) == 0 {
		return nil, fmt.Errorf("web zip archive is empty")
	}
	return res, nil
}

// PackDirectoryToZip zips a local web build directory into outZip while skipping
// sensitive dotfiles, keys, databases, VCS dirs, and macOS junk.
func PackDirectoryToZip(srcDir, outZip string) (int, int64, error) {
	files, sz, err := PackDirectoryToZipWithManifest(srcDir, outZip)
	return len(files), sz, err
}

// PackDirectoryToZipWithManifest zips a local web build directory into outZip (mode 0600)
// and returns the list of packed relative paths and archive size.
func PackDirectoryToZipWithManifest(srcDir, outZip string) ([]string, int64, error) {
	absSrc, err := filepath.Abs(srcDir)
	if err != nil {
		return nil, 0, err
	}
	info, err := os.Stat(absSrc)
	if err != nil {
		return nil, 0, fmt.Errorf("stat source dir: %w", err)
	}
	if !info.IsDir() {
		return nil, 0, fmt.Errorf("%s is not a directory", srcDir)
	}

	f, err := os.OpenFile(outZip, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, 0, fmt.Errorf("create zip: %w", err)
	}
	zw := zip.NewWriter(f)

	var packedFiles []string
	walkErr := filepath.WalkDir(absSrc, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == absSrc {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if IsSensitiveWebDir(name) {
				return filepath.SkipDir
			}
			return nil
		}
		if IsSensitiveWebFile(name) {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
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
		relSlash := filepath.ToSlash(rel)
		hdr.Name = relSlash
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
		packedFiles = append(packedFiles, relSlash)
		return nil
	})
	closeZipErr := zw.Close()
	closeFileErr := f.Close()
	if walkErr != nil {
		return nil, 0, walkErr
	}
	if closeZipErr != nil {
		return nil, 0, closeZipErr
	}
	if closeFileErr != nil {
		return nil, 0, closeFileErr
	}
	if len(packedFiles) == 0 {
		return nil, 0, fmt.Errorf("source directory %s contains no packable files", srcDir)
	}
	stat, err := os.Stat(outZip)
	if err != nil {
		return packedFiles, 0, err
	}
	return packedFiles, stat.Size(), nil
}
