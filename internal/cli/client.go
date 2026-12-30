package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/talisk/droplane/internal/auth"
	"github.com/talisk/droplane/internal/model"
)

// Client communicates with a remote Droplane server over HTTP(S).
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// NewClient constructs a Droplane API client that blocks cross-origin and protocol-downgrade redirects.
func NewClient(baseURL, token string) *Client {
	c, _ := NewClientWithCA(baseURL, token, "")
	return c
}

// NewClientWithCA constructs a Droplane API client with optional additional PEM root CA certificates
// for private/internal HTTPS deployments (in addition to system roots and SSL_CERT_FILE).
func NewClientWithCA(baseURL, token, caFile string) (*Client, error) {
	cleanBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	var transport http.RoundTripper
	if p := strings.TrimSpace(caFile); p != "" {
		pemBytes, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read ca_file %q: %w", p, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("ca_file %q contains no valid PEM certificates", p)
		}
		baseTransport, ok := http.DefaultTransport.(*http.Transport)
		var cloned *http.Transport
		if ok && baseTransport != nil {
			cloned = baseTransport.Clone()
		} else {
			cloned = &http.Transport{}
		}
		if cloned.TLSClientConfig == nil {
			cloned.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		cloned.TLSClientConfig.RootCAs = pool
		transport = cloned
	}
	return &Client{
		BaseURL: cleanBase,
		Token:   token,
		HTTP: &http.Client{
			Timeout:   15 * time.Minute, // allow large IPA/APK uploads over WAN
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return fmt.Errorf("too many redirects")
				}
				prev := via[len(via)-1]
				if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
					return fmt.Errorf("refusing https to http redirect")
				}
				prevOrig, err1 := CanonicalOrigin(prev.URL.String())
				nextOrig, err2 := CanonicalOrigin(req.URL.String())
				if err1 != nil || err2 != nil || prevOrig != nextOrig {
					return fmt.Errorf("refusing redirect to unauthorized origin")
				}
				return nil
			},
		},
	}, nil
}

func (c *Client) validateAuthenticatedRequest() error {
	if err := ValidateClientServerURL(c.BaseURL); err != nil {
		return err
	}
	if strings.TrimSpace(c.Token) == "" {
		return fmt.Errorf("missing authentication token")
	}
	if auth.IsSecretPlaceholder(c.Token) {
		return fmt.Errorf("refusing placeholder authentication token")
	}
	return nil
}

// UploadParams holds metadata and optional file path for publishing a release.
type UploadParams struct {
	App         string
	AppName     string
	Kind        model.Kind
	Version     string
	BuildNumber string
	BundleID    string
	Channel     string
	Notes       string
	CommitSHA   string
	Branch      string
	TTL         string
	ExternalURL string
	TFStatus    string
	SPAFallback *bool
	Resign      bool
	Silent      bool
	FilePath    string
}

// CreateGroupParams aggregates existing release tokens under one smart-routing group URL.
type CreateGroupParams struct {
	App     string   `json:"app,omitempty"`
	AppName string   `json:"app_name,omitempty"`
	Version string   `json:"version,omitempty"`
	Notes   string   `json:"notes,omitempty"`
	TTL     string   `json:"ttl,omitempty"`
	Tokens  []string `json:"tokens"`
	Silent  bool     `json:"silent,omitempty"`
}

// CreateRelease streams the artifact and metadata to POST /api/v1/releases.
func (c *Client) CreateRelease(ctx context.Context, p UploadParams) (*model.ReleaseResponse, error) {
	if err := c.validateAuthenticatedRequest(); err != nil {
		return nil, err
	}
	if p.Kind == model.KindIOSTestFlight && p.FilePath == "" {
		payload := map[string]any{
			"app":          p.App,
			"app_name":     p.AppName,
			"kind":         p.Kind,
			"version":      p.Version,
			"build_number": p.BuildNumber,
			"bundle_id":    p.BundleID,
			"channel":      p.Channel,
			"notes":        p.Notes,
			"commit_sha":   p.CommitSHA,
			"branch":       p.Branch,
			"ttl":          p.TTL,
			"external_url": p.ExternalURL,
			"tf_status":    p.TFStatus,
			"silent":       p.Silent,
		}
		raw, _ := json.Marshal(payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/v1/releases", bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+c.Token)
		return c.doReleaseRequest(req)
	}

	// Buffer only the multipart framing. A bounded reader streams the file
	// between its header and the closing boundary, so the server can reserve
	// the upload size before it starts reading the body.
	var frame bytes.Buffer
	mw := multipart.NewWriter(&frame)
	fields := map[string]string{
		"app":          p.App,
		"app_name":     p.AppName,
		"kind":         string(p.Kind),
		"version":      p.Version,
		"build_number": p.BuildNumber,
		"bundle_id":    p.BundleID,
		"channel":      p.Channel,
		"notes":        p.Notes,
		"commit_sha":   p.CommitSHA,
		"branch":       p.Branch,
		"ttl":          p.TTL,
		"external_url": p.ExternalURL,
		"tf_status":    p.TFStatus,
	}
	if p.SPAFallback != nil && !*p.SPAFallback {
		fields["spa_fallback"] = "false"
	}
	if p.Resign {
		fields["resign"] = "true"
	}
	if p.Silent {
		fields["silent"] = "true"
	}
	for k, v := range fields {
		if v != "" {
			if err := mw.WriteField(k, v); err != nil {
				return nil, err
			}
		}
	}
	if err := checkArtifactFile(p.FilePath); err != nil {
		return nil, err
	}
	f, err := os.Open(p.FilePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("artifact %q must be a regular file", p.FilePath)
	}
	if _, err := mw.CreateFormFile("file", filepath.Base(p.FilePath)); err != nil {
		return nil, err
	}
	headerLen := frame.Len()
	if err := mw.Close(); err != nil {
		return nil, err
	}
	body := io.MultiReader(
		bytes.NewReader(frame.Bytes()[:headerLen]),
		io.LimitReader(f, fi.Size()),
		bytes.NewReader(frame.Bytes()[headerLen:]),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/v1/releases", body)
	if err != nil {
		return nil, err
	}
	req.ContentLength = int64(frame.Len()) + fi.Size()
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+c.Token)
	return c.doReleaseRequest(req)
}

// Check before opening so a path such as a FIFO cannot block an upload.
func checkArtifactFile(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Size() == 0 {
		return fmt.Errorf("artifact %q must be a non-empty regular file", path)
	}
	if strings.ContainsAny(filepath.Base(path), "\r\n") {
		return fmt.Errorf("artifact file name must not contain newlines")
	}
	return nil
}

// Keep the response code separate from the message. A group rejection can
// include a child token in its error text, which bundle diagnostics must omit.
type publishHTTPError struct {
	status  int
	direct  bool
	message string
}

func (e *publishHTTPError) Error() string { return e.message }

func publishError(action string, resp *http.Response, body []byte) error {
	var apiErr struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &apiErr)
	if apiErr.Error == "" {
		apiErr.Error = strings.TrimSpace(string(body))
	}
	return &publishHTTPError{
		status:  resp.StatusCode,
		direct:  resp.Request != nil && resp.Request.Response == nil,
		message: fmt.Sprintf("%s HTTP %d: %s", action, resp.StatusCode, apiErr.Error),
	}
}

func (c *Client) doReleaseRequest(req *http.Request) (*model.ReleaseResponse, error) {
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, publishError("server returned", resp, body)
	}
	var out model.ReleaseResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode release response: %w", err)
	}
	return &out, nil
}

// ListReleases fetches recent releases via GET /api/v1/releases.
func (c *Client) ListReleases(ctx context.Context, app, kind string, includeClosed bool, limit int) ([]model.ReleaseResponse, error) {
	if err := c.validateAuthenticatedRequest(); err != nil {
		return nil, err
	}
	q := url.Values{}
	if app != "" {
		q.Set("app", app)
	}
	if kind != "" {
		q.Set("kind", kind)
	}
	if includeClosed {
		q.Set("include_closed", "1")
	}
	if limit > 0 {
		q.Set("limit", fmt.Sprintf("%d", limit))
	}
	endpoint := c.BaseURL + "/api/v1/releases"
	if encoded := q.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list releases HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload struct {
		Releases []model.ReleaseResponse `json:"releases"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	return payload.Releases, nil
}

// RevokeReleaseResult captures truthful access-revocation, file-deletion, and DB-metadata status from DELETE /api/v1/releases/{token}.
type RevokeReleaseResult struct {
	Token           string `json:"token"`
	Status          string `json:"status"`
	AccessRevoked   bool   `json:"access_revoked"`
	FilesDeleted    bool   `json:"files_deleted"`
	MetadataCleared *bool  `json:"metadata_cleared,omitempty"`
	ReclaimedBytes  int64  `json:"reclaimed_bytes"`
	CleanupError    string `json:"cleanup_error,omitempty"`
}

// RevokeGroupResult captures truthful group revocation and cascade cleanup results from DELETE /api/v1/groups/{token}.
type RevokeGroupResult struct {
	Token                  string   `json:"token"`
	Status                 string   `json:"status"`
	RevokedReleases        bool     `json:"revoked_releases"`
	RevokedCount           int      `json:"revoked_count"`
	FilesDeleted           int      `json:"files_deleted"`
	ReclaimedBytes         int64    `json:"reclaimed_bytes"`
	FailedTokens           []string `json:"failed_tokens,omitempty"`
	PendingCleanup         []string `json:"pending_cleanup,omitempty"`
	PendingMetadataCleanup []string `json:"pending_metadata_cleanup,omitempty"`
}

// RevokeRelease revokes a release token via DELETE /api/v1/releases/{token} and returns truthful cleanup details.
func (c *Client) RevokeRelease(ctx context.Context, token string) (*RevokeReleaseResult, error) {
	if err := c.validateAuthenticatedRequest(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.BaseURL+"/api/v1/releases/"+url.PathEscape(token), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("revoke HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out RevokeReleaseResult
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode revoke response: %w", err)
	}
	return &out, nil
}

// Health checks GET /healthz.
func (c *Client) Health(ctx context.Context) error {
	if err := ValidateClientServerURL(c.BaseURL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// WhoAmIResult summarizes the authenticated token's role and scope from GET /api/v1/auth/whoami.
type WhoAmIResult struct {
	Authenticated   bool     `json:"authenticated"`
	Role            string   `json:"role"`
	CanResign       bool     `json:"can_resign"`
	AllowTrollStore *bool    `json:"allow_trollstore,omitempty"` // absent on older servers
	AllowedApps     []string `json:"allowed_apps,omitempty"`
}

// AuthWhoAmI verifies any configured API token (admin, upload, or sign) against GET /api/v1/auth/whoami.
func (c *Client) AuthWhoAmI(ctx context.Context) (*WhoAmIResult, int, error) {
	if err := c.validateAuthenticatedRequest(); err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/v1/auth/whoami", nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		var apiErr struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &apiErr)
		if apiErr.Error != "" {
			return nil, resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, apiErr.Error)
		}
		return nil, resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out WhoAmIResult
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("decode whoami response: %w", err)
	}
	if !out.Authenticated || out.Role == "" {
		return nil, resp.StatusCode, fmt.Errorf("invalid whoami response")
	}
	return &out, resp.StatusCode, nil
}

// Check before any local signing or uploads, including the earlier members of a bundle.
func (c *Client) checkPublishPolicy(ctx context.Context, trollStore, remoteSign bool) error {
	if !trollStore && !remoteSign {
		return nil
	}
	_, err := c.publishPolicy(ctx, trollStore, remoteSign)
	return err
}

func (c *Client) publishPolicy(ctx context.Context, trollStore, remoteSign bool) (*WhoAmIResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	who, status, err := c.AuthWhoAmI(ctx)
	if status == http.StatusNotFound {
		return nil, nil // pre-whoami server, never assume admin rights
	}
	if err != nil {
		if status != 0 && status != http.StatusOK {
			return nil, fmt.Errorf("check publishing policy: HTTP %d", status)
		}
		return nil, fmt.Errorf("check publishing policy: %w", err)
	}
	if trollStore && who.AllowTrollStore != nil && !*who.AllowTrollStore {
		return nil, fmt.Errorf("ios-trollstore publishing is disabled on this server")
	}
	if remoteSign && !who.CanResign {
		return nil, fmt.Errorf("token is not authorized for server-side resigning")
	}
	return who, nil
}

// Stats queries GET /api/v1/stats.
func (c *Client) Stats(ctx context.Context) (map[string]any, error) {
	if err := c.validateAuthenticatedRequest(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/v1/stats", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("stats HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// CreateGroup registers a multi-platform ReleaseGroup via POST /api/v1/groups.
func (c *Client) CreateGroup(ctx context.Context, p CreateGroupParams) (*model.ReleaseGroupResponse, error) {
	if err := c.validateAuthenticatedRequest(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/v1/groups", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, publishError("create group", resp, body)
	}
	var out model.ReleaseGroupResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode group response: %w", err)
	}
	return &out, nil
}

// RevokeGroup revokes a release group (and optionally all child releases) via DELETE /api/v1/groups/{token}.
func (c *Client) RevokeGroup(ctx context.Context, token string, revokeReleases bool) (*RevokeGroupResult, error) {
	if err := c.validateAuthenticatedRequest(); err != nil {
		return nil, err
	}
	endpoint := c.BaseURL + "/api/v1/groups/" + url.PathEscape(token)
	if revokeReleases {
		endpoint += "?revoke_releases=1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("revoke group HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out RevokeGroupResult
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode revoke group response: %w", err)
	}
	return &out, nil
}
