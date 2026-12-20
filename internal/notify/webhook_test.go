package notify

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/talisk/droplane/internal/model"
)

type failingRoundTripper struct {
	err error
}

func (f failingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return nil, &url.Error{Op: "Post", URL: req.URL.String(), Err: f.err}
}

func TestNotificationErrorsNeverLeakSecretURLsOrReleaseLinks(t *testing.T) {
	// M-15: Transport errors from SendRelease and SendGroup must strip URL paths, query strings,
	// Bark device keys, webhook tokens, userinfo, and never echo full release links.
	const (
		webhookSecret = "whsec_super_secret_token_987654321"
		barkKey       = "BarkDeviceSecretKeyXYZ98765"
		releaseToken  = "secretreleasetoken12345678"
	)

	rel := &model.ReleaseResponse{
		Release: model.Release{
			Token:   releaseToken,
			AppSlug: "demo",
			AppName: "Demo",
			Kind:    model.KindWeb,
		},
		URLs: model.ReleaseURLs{
			LandingURL: "https://drop.example.com/r/" + releaseToken,
		},
	}
	grp := &model.ReleaseGroupResponse{
		ReleaseGroup: model.ReleaseGroup{
			Token:   releaseToken,
			AppSlug: "demo",
			AppName: "Demo",
		},
		URLs: model.GroupURLs{
			GroupURL: "https://drop.example.com/g/" + releaseToken,
		},
	}

	httpCli := &http.Client{
		Transport: failingRoundTripper{err: errors.New("dial tcp 192.0.2.1:443: i/o timeout")},
	}

	// 1. Webhook error (single release + group)
	whClient := &Client{
		WebhookURL: "https://user:pass@hooks.example.com/services/" + webhookSecret + "?api_key=" + webhookSecret,
		HTTP:       httpCli,
	}
	for _, err := range []error{
		whClient.SendRelease(context.Background(), rel),
		whClient.SendGroup(context.Background(), grp),
	} {
		if err == nil {
			t.Fatal("expected webhook transport error")
		}
		msg := err.Error()
		for _, forbidden := range []string{webhookSecret, "user:pass", "api_key", "/services/", releaseToken} {
			if strings.Contains(msg, forbidden) {
				t.Fatalf("webhook error leaked %q: %s", forbidden, msg)
			}
		}
		if !strings.Contains(msg, "https://hooks.example.com") {
			t.Fatalf("expected sanitized target origin in error, got: %s", msg)
		}
	}

	// 2. Bark error (single release + group)
	barkClient := &Client{
		BarkURL: "https://bark.example.com/" + barkKey + "?group=secret",
		HTTP:    httpCli,
	}
	for _, err := range []error{
		barkClient.SendRelease(context.Background(), rel),
		barkClient.SendGroup(context.Background(), grp),
	} {
		if err == nil {
			t.Fatal("expected bark transport error")
		}
		msg := err.Error()
		for _, forbidden := range []string{barkKey, "group=secret", releaseToken} {
			if strings.Contains(msg, forbidden) {
				t.Fatalf("bark error leaked %q: %s", forbidden, msg)
			}
		}
		if !strings.Contains(msg, "https://bark.example.com") {
			t.Fatalf("expected sanitized bark origin in error, got: %s", msg)
		}
	}
}

func TestNotifications_RefuseCrossOriginRedirectsWithoutLeakingPayload(t *testing.T) {
	// M-06 & M-15: A 307/308 redirect from a Webhook or Bark endpoint to a second origin
	// MUST be refused, and the second origin MUST receive zero requests or release links.
	var secondHits int
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer second.Close()

	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL+"/capture", http.StatusTemporaryRedirect)
	}))
	defer first.Close()

	relTok := "tok" + strings.Repeat("a", 23)
	rel := &model.ReleaseResponse{
		Release: model.Release{Token: relTok, AppSlug: "demo", AppName: "Demo", Kind: model.KindWeb},
		URLs:    model.ReleaseURLs{LandingURL: "https://drop.example.com/r/" + relTok},
	}

	wh := &Client{WebhookURL: first.URL + "/hook/secret", HTTP: first.Client()}
	if err := wh.SendRelease(context.Background(), rel); err == nil {
		t.Fatal("expected webhook redirect to be refused")
	}
	bark := &Client{BarkURL: first.URL + "/BarkKey123", HTTP: first.Client()}
	if err := bark.SendRelease(context.Background(), rel); err == nil {
		t.Fatal("expected bark redirect to be refused")
	}
	if secondHits != 0 {
		t.Fatalf("second origin received %d redirected notification requests!", secondHits)
	}
}
