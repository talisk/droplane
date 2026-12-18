package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/talisk/droplane/internal/model"
)

// Client dispatches optional release webhooks and Bark push notifications.
type Client struct {
	WebhookURL string
	BarkURL    string // e.g. https://bark.example.com/<device-key> (kept in private env/config)
	HTTP       *http.Client
}

// SendRelease posts a non-fatal notification for a newly published release.
func (c *Client) SendRelease(ctx context.Context, rel *model.ReleaseResponse) error {
	if c == nil || (c.WebhookURL == "" && c.BarkURL == "") {
		return nil
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 8 * time.Second}
	}

	var firstErr error
	if c.WebhookURL != "" {
		payload := map[string]any{
			"event":   "release.published",
			"release": rel,
		}
		body, _ := json.Marshal(payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.WebhookURL, bytes.NewReader(body))
		if err != nil {
			firstErr = err
		} else {
			req.Header.Set("Content-Type", "application/json")
			resp, err := httpClient.Do(req)
			if err != nil {
				firstErr = err
			} else {
				_ = resp.Body.Close()
				if resp.StatusCode >= 300 {
					firstErr = fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
				}
			}
		}
	}

	if c.BarkURL != "" {
		title := fmt.Sprintf("Droplane · %s (%s)", rel.AppName, rel.Kind.Label())
		parts := []string{}
		if rel.Version != "" {
			v := "v" + strings.TrimPrefix(rel.Version, "v")
			if rel.BuildNumber != "" {
				v += " (" + rel.BuildNumber + ")"
			}
			parts = append(parts, v)
		}
		if rel.Notes != "" {
			parts = append(parts, rel.Notes)
		}
		if len(parts) == 0 {
			parts = append(parts, rel.URLs.LandingURL)
		}
		barkPayload := map[string]any{
			"title": title,
			"body":  strings.Join(parts, " · "),
			"url":   rel.URLs.LandingURL,
			"group": "droplane",
		}
		if rel.URLs.IconURL != "" {
			barkPayload["icon"] = rel.URLs.IconURL
		}
		body, _ := json.Marshal(barkPayload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.BarkURL, "/"), bytes.NewReader(body))
		if err != nil && firstErr == nil {
			firstErr = err
		} else if err == nil {
			req.Header.Set("Content-Type", "application/json")
			resp, err := httpClient.Do(req)
			if err != nil && firstErr == nil {
				firstErr = err
			} else if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode >= 300 && firstErr == nil {
					firstErr = fmt.Errorf("bark returned HTTP %d", resp.StatusCode)
				}
			}
		}
	}
	return firstErr
}

// SendGroup posts a single unified notification for a multi-platform ReleaseGroup.
func (c *Client) SendGroup(ctx context.Context, grp *model.ReleaseGroupResponse) error {
	if c == nil || (c.WebhookURL == "" && c.BarkURL == "") {
		return nil
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 8 * time.Second}
	}

	var firstErr error
	if c.WebhookURL != "" {
		payload := map[string]any{
			"event": "group.published",
			"group": grp,
		}
		body, _ := json.Marshal(payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.WebhookURL, bytes.NewReader(body))
		if err != nil {
			firstErr = err
		} else {
			req.Header.Set("Content-Type", "application/json")
			resp, err := httpClient.Do(req)
			if err != nil {
				firstErr = err
			} else {
				_ = resp.Body.Close()
				if resp.StatusCode >= 300 {
					firstErr = fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
				}
			}
		}
	}

	if c.BarkURL != "" {
		var labels []string
		var iconURL string
		for _, r := range grp.Releases {
			labels = append(labels, r.Kind.Label())
			if iconURL == "" && r.URLs.IconURL != "" {
				iconURL = r.URLs.IconURL
			}
		}
		title := fmt.Sprintf("Droplane · %s (多端分流发布)", grp.AppName)
		parts := []string{}
		if grp.Version != "" {
			parts = append(parts, "v"+strings.TrimPrefix(grp.Version, "v"))
		}
		if len(labels) > 0 {
			parts = append(parts, strings.Join(labels, " / "))
		}
		if grp.Notes != "" {
			parts = append(parts, grp.Notes)
		}
		if len(parts) == 0 {
			parts = append(parts, grp.URLs.GroupURL)
		}
		barkPayload := map[string]any{
			"title": title,
			"body":  strings.Join(parts, " · "),
			"url":   grp.URLs.GroupURL,
			"group": "droplane",
		}
		if iconURL != "" {
			barkPayload["icon"] = iconURL
		}
		body, _ := json.Marshal(barkPayload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.BarkURL, "/"), bytes.NewReader(body))
		if err != nil && firstErr == nil {
			firstErr = err
		} else if err == nil {
			req.Header.Set("Content-Type", "application/json")
			resp, err := httpClient.Do(req)
			if err != nil && firstErr == nil {
				firstErr = err
			} else if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode >= 300 && firstErr == nil {
					firstErr = fmt.Errorf("bark returned HTTP %d", resp.StatusCode)
				}
			}
		}
	}
	return firstErr
}
