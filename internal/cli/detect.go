package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/talisk/droplane/internal/model"
)

// GitMeta captures optional Git branch and commit SHA from the current repository.
type GitMeta struct {
	Branch    string
	CommitSHA string
}

// DetectGitMeta reads current branch and short SHA without failing outside Git repos.
func DetectGitMeta(dir string) GitMeta {
	var m GitMeta
	if out, err := exec.Command("git", "-C", dir, "rev-parse", "--abbrev-ref", "HEAD").Output(); err == nil {
		m.Branch = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output(); err == nil {
		m.CommitSHA = strings.TrimSpace(string(out))
	}
	return m
}

// DetectAppSlug derives a sensible default app slug from the working directory name.
func DetectAppSlug(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "app"
	}
	slug, err := model.NormalizeSlug(filepath.Base(abs))
	if err != nil || slug == "" {
		return "app"
	}
	return slug
}

// DetectWebDir locates explicit frontend static build output directories.
// It intentionally does NOT fall back to the working directory itself so source roots
// containing index.html (e.g. Vite projects) are never packaged accidentally.
func DetectWebDir(dir string) string {
	candidates := []string{
		"dist",
		"build/web",
		"build",
		"out",
		".output/public",
		"public",
	}
	for _, c := range candidates {
		full := filepath.Join(dir, c)
		if fi, err := os.Stat(filepath.Join(full, "index.html")); err == nil && !fi.IsDir() {
			return full
		}
	}
	return ""
}

// IsLikelyProjectRoot reports whether dir appears to be a source repository or project root
// rather than an isolated build output directory.
func IsLikelyProjectRoot(dir string) bool {
	markers := []string{
		".git",
		"package.json",
		"go.mod",
		"Cargo.toml",
		"pyproject.toml",
		"pom.xml",
		"Gemfile",
		"composer.json",
		"pubspec.yaml",
		"droplane.yaml",
		".droplane.yaml",
		"droplane.yml",
		".droplane.yml",
		"Dockerfile",
		"docker-compose.yml",
		"docker-compose.yaml",
		"Makefile",
	}
	for _, m := range markers {
		if _, err := os.Stat(filepath.Join(dir, m)); err == nil {
			return true
		}
	}
	return false
}

// DetectAndroidAPK locates the newest APK in common Gradle / Flutter output paths.
func DetectAndroidAPK(dir string) string {
	patterns := []string{
		"build/app/outputs/flutter-apk/*release*.apk",
		"build/app/outputs/flutter-apk/*.apk",
		"app/build/outputs/apk/release/*.apk",
		"android/app/build/outputs/apk/release/*.apk",
		"app/build/outputs/apk/debug/*.apk",
		"android/app/build/outputs/apk/debug/*.apk",
		"*.apk",
	}
	return findNewestMatch(dir, patterns)
}

// DetectIOSArtifact locates the newest .xcarchive, .ipa, or .tipa in common build paths.
func DetectIOSArtifact(dir string) string {
	patterns := []string{
		"build/ios/ipa/*.ipa",
		"build/ios/archive/*.xcarchive",
		"build/*.xcarchive",
		"build/*.ipa",
		"build/*.tipa",
		"*.xcarchive",
		"*.ipa",
		"*.tipa",
	}
	return findNewestMatch(dir, patterns)
}

func findNewestMatch(baseDir string, patterns []string) string {
	var best string
	var bestMod int64
	for _, pat := range patterns {
		matches, _ := filepath.Glob(filepath.Join(baseDir, pat))
		for _, m := range matches {
			fi, err := os.Stat(m)
			if err != nil {
				continue
			}
			if best == "" || fi.ModTime().UnixNano() > bestMod {
				best = m
				bestMod = fi.ModTime().UnixNano()
			}
		}
		if best != "" {
			return best
		}
	}
	return ""
}
