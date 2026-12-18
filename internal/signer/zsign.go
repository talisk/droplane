package signer

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// ZSignConfig configures optional Linux/cross-platform IPA re-signing using zhlynn/zsign (MIT).
type ZSignConfig struct {
	BinaryPath       string // path to zsign binary (default "zsign")
	P12Path          string // path to .p12 certificate
	P12Password      string // password for .p12
	ProvisionPath    string // path to .mobileprovision
	BundleIDOverride string // optional new bundle identifier
	DisplayName      string // optional new display name
}

// Enabled reports whether server-side zsign re-signing has all required inputs configured.
func (c ZSignConfig) Enabled() bool {
	return c.P12Path != "" && c.ProvisionPath != ""
}

// ResignWithZSign invokes the external zsign CLI (MIT) to re-sign an IPA into outputPath.
func ResignWithZSign(ctx context.Context, cfg ZSignConfig, inputIPA, outputIPA string) error {
	if !cfg.Enabled() {
		return fmt.Errorf("zsign is not configured: p12 and mobileprovision paths are required")
	}
	bin := cfg.BinaryPath
	if bin == "" {
		bin = "zsign"
	}
	if _, err := exec.LookPath(bin); err != nil {
		return fmt.Errorf("zsign binary %q not found in PATH: %w", bin, err)
	}
	if _, err := os.Stat(cfg.P12Path); err != nil {
		return fmt.Errorf("p12 certificate unreadable: %w", err)
	}
	if _, err := os.Stat(cfg.ProvisionPath); err != nil {
		return fmt.Errorf("mobileprovision unreadable: %w", err)
	}

	args := []string{
		"-k", cfg.P12Path,
		"-m", cfg.ProvisionPath,
		"-o", outputIPA,
		"-z", "6",
	}
	if cfg.P12Password != "" {
		args = append(args, "-p", cfg.P12Password)
	}
	if cfg.BundleIDOverride != "" {
		args = append(args, "-b", cfg.BundleIDOverride)
	}
	if cfg.DisplayName != "" {
		args = append(args, "-n", cfg.DisplayName)
	}
	args = append(args, inputIPA)

	cmd := exec.CommandContext(ctx, bin, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		// Sanitize output so certificate passwords are never echoed back in error messages.
		msg := out.String()
		if cfg.P12Password != "" {
			msg = strings.ReplaceAll(msg, cfg.P12Password, "***")
		}
		return fmt.Errorf("zsign failed: %w: %s", err, strings.TrimSpace(msg))
	}
	return nil
}
