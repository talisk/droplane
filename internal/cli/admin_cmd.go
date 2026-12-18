package cli

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/talisk/droplane/internal/auth"
	"github.com/talisk/droplane/internal/store"
)

func runAdmin(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printAdminUsage(stderr)
		return 2
	}
	switch args[0] {
	case "hash-password":
		return runAdminHashPassword(args[1:], stdout, stderr)
	case "reset-2fa":
		return runAdminReset2FA(args[1:], stdout, stderr)
	case "reset-password":
		return runAdminResetPassword(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printAdminUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown admin subcommand %q\n\n", args[0])
		printAdminUsage(stderr)
		return 2
	}
}

func printAdminUsage(w io.Writer) {
	fmt.Fprint(w, `Droplane Admin Utilities (offline password hashing & emergency server recovery)

Usage:
  droplane admin hash-password                      Generate a $pbkdf2-sha256$ hash for DROPLANE_ADMIN_PASSWORD_HASH (reads stdin)
  droplane admin reset-password [--data-dir ./data] [--username admin]
                                                    Reset standalone admin password directly in SQLite (reads password from stdin)
  droplane admin reset-2fa      [--data-dir ./data] Disable TOTP 2FA on local SQLite and revoke active sessions
`)
}

func readPasswordLine(stdin io.Reader, stderr io.Writer, prompt string) (string, error) {
	if fi, err := os.Stdin.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) != 0 && stdin == os.Stdin {
		fmt.Fprint(stderr, prompt)
	}
	br := bufio.NewReader(stdin)
	line, err := br.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func runAdminHashPassword(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("admin hash-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pw, err := readPasswordLine(os.Stdin, stderr, "Enter password (>= 10 chars): ")
	if err != nil {
		fmt.Fprintf(stderr, "error reading password: %v\n", err)
		return 1
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, hash)
	return 0
}

func runAdminReset2FA(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("admin reset-2fa", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := os.Getenv("DROPLANE_DATA_DIR")
	if strings.TrimSpace(dataDir) == "" {
		dataDir = "./data"
	}
	fs.StringVar(&dataDir, "data-dir", dataDir, "Droplane data directory containing droplane.db")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, err := store.Open(filepath.Join(dataDir, "droplane.db"))
	if err != nil {
		fmt.Fprintf(stderr, "error opening database: %v\n", err)
		return 1
	}
	defer st.Close()

	ctx := context.Background()
	now := time.Now().UTC()
	if err := st.DisableAdminTOTP(ctx, now); err != nil {
		fmt.Fprintf(stderr, "error disabling 2FA: %v\n", err)
		return 1
	}
	revoked, _ := st.DeleteAllAdminSessions(ctx)
	fmt.Fprintf(stdout, "Disabled TOTP 2FA and revoked %d active admin session(s).\n", revoked)
	return 0
}

func runAdminResetPassword(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("admin reset-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := os.Getenv("DROPLANE_DATA_DIR")
	if strings.TrimSpace(dataDir) == "" {
		dataDir = "./data"
	}
	var username string
	fs.StringVar(&dataDir, "data-dir", dataDir, "Droplane data directory containing droplane.db")
	fs.StringVar(&username, "username", "admin", "Standalone admin username")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	normUser, err := auth.NormalizeUsername(username)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	pw, err := readPasswordLine(os.Stdin, stderr, "Enter new password (>= 10 chars): ")
	if err != nil {
		fmt.Fprintf(stderr, "error reading password: %v\n", err)
		return 1
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	st, err := store.Open(filepath.Join(dataDir, "droplane.db"))
	if err != nil {
		fmt.Fprintf(stderr, "error opening database: %v\n", err)
		return 1
	}
	defer st.Close()

	ctx := context.Background()
	now := time.Now().UTC()
	if err := st.UpsertAdminAccount(ctx, normUser, hash, now); err != nil {
		fmt.Fprintf(stderr, "error updating admin account: %v\n", err)
		return 1
	}
	revoked, _ := st.DeleteAllAdminSessions(ctx)
	fmt.Fprintf(stdout, "Updated standalone admin account %q and revoked %d active session(s).\n", normUser, revoked)
	return 0
}
