// Copyright 2016 The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

// Tests for /-/reload hardening: optional bearer token authentication and
// minimum-interval rate limiting. Both features are disabled by default
// (empty token, 30s interval) to preserve backwards compatibility.

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"

	"github.com/prometheus/blackbox_exporter/config"
	"github.com/prometheus/blackbox_exporter/prober"
)

// newReloadTestMux builds the main mux with the given bearer token and
// rate-limit interval. A background goroutine drains reloadCh and returns
// nil so the handler never blocks waiting for the reload goroutine.
func newReloadTestMux(t *testing.T, token string, interval time.Duration) *http.ServeMux {
	t.Helper()

	sc := config.NewSafeConfig(prometheus.NewRegistry())
	if err := sc.ReloadConfig("config/testdata/blackbox-good.yml", promslog.NewNopLogger()); err != nil {
		t.Fatalf("failed to load test config: %v", err)
	}

	beURL, err := url.Parse("http://localhost:9115/")
	if err != nil {
		t.Fatalf("failed to parse base URL: %v", err)
	}

	reloadCh := make(chan chan error, 1)
	go func() {
		for rc := range reloadCh {
			rc <- nil
		}
	}()
	t.Cleanup(func() { close(reloadCh) })

	counter := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "test_reload_module_unknown_total_" + t.Name(),
	})
	return newMux(
		"/",
		reloadCh,
		beURL,
		sc,
		promslog.NewNopLogger(),
		&prober.ResultHistory{},
		0.5,
		counter,
		&promslog.Config{},
		token,
		interval,
	)
}

// postReload sends a POST to <serverURL>/-/reload with an optional bearer token.
func postReload(t *testing.T, serverURL, token string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, serverURL+"/-/reload", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /-/reload: %v", err)
	}
	resp.Body.Close()
	return resp
}

// TestReloadRequiresPOST verifies that non-POST methods are rejected with 405.
func TestReloadRequiresPOST(t *testing.T) {
	ts := httptest.NewServer(newReloadTestMux(t, "", 30*time.Second))
	defer ts.Close()

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		t.Run(method, func(t *testing.T) {
			req, err := http.NewRequest(method, ts.URL+"/-/reload", nil)
			if err != nil {
				t.Fatalf("http.NewRequest: %v", err)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("%s /-/reload: %v", method, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("%s /-/reload: got %d, want 405", method, resp.StatusCode)
			}
		})
	}
}

// TestReloadRequiresBearerToken verifies that POST without an Authorization
// header returns 401 when a token is configured.
func TestReloadRequiresBearerToken(t *testing.T) {
	ts := httptest.NewServer(newReloadTestMux(t, "secret-token", 30*time.Second))
	defer ts.Close()

	resp := postReload(t, ts.URL, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST without token: got %d, want 401", resp.StatusCode)
	}
}

// TestReloadWrongBearerToken verifies that a POST with an incorrect token
// returns 401.
func TestReloadWrongBearerToken(t *testing.T) {
	ts := httptest.NewServer(newReloadTestMux(t, "secret-token", 30*time.Second))
	defer ts.Close()

	resp := postReload(t, ts.URL, "not-the-right-token")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST with wrong token: got %d, want 401", resp.StatusCode)
	}
}

// TestReloadCorrectBearerToken verifies that POST with the correct token
// succeeds.
func TestReloadCorrectBearerToken(t *testing.T) {
	ts := httptest.NewServer(newReloadTestMux(t, "secret-token", 30*time.Second))
	defer ts.Close()

	resp := postReload(t, ts.URL, "secret-token")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST with correct token: got %d, want 200", resp.StatusCode)
	}
}

// TestReloadNoAuthWhenTokenEmpty verifies that when no token is configured,
// POST is accepted without any Authorization header (backwards-compatible).
func TestReloadNoAuthWhenTokenEmpty(t *testing.T) {
	ts := httptest.NewServer(newReloadTestMux(t, "", 30*time.Second))
	defer ts.Close()

	resp := postReload(t, ts.URL, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST without token (token not configured): got %d, want 200", resp.StatusCode)
	}
}

// TestReloadRateLimitRejectsSecondRequest verifies that a second POST within
// the rate-limit interval returns 429. Uses a 24-hour interval so any
// back-to-back request pair triggers the limiter reliably in CI.
func TestReloadRateLimitRejectsSecondRequest(t *testing.T) {
	ts := httptest.NewServer(newReloadTestMux(t, "", 24*time.Hour))
	defer ts.Close()

	first := postReload(t, ts.URL, "")
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first POST: got %d, want 200", first.StatusCode)
	}

	second := postReload(t, ts.URL, "")
	if second.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second POST (should be rate-limited): got %d, want 429", second.StatusCode)
	}
}

// TestReloadAuthCheckedBeforeRateLimit verifies that auth is evaluated before
// the rate-limit guard, so a wrong token always returns 401 even after the
// bucket is exhausted — avoiding leaking rate-limit state to unauthenticated
// callers.
func TestReloadAuthCheckedBeforeRateLimit(t *testing.T) {
	ts := httptest.NewServer(newReloadTestMux(t, "secret-token", 24*time.Hour))
	defer ts.Close()

	first := postReload(t, ts.URL, "secret-token")
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first POST (valid): got %d, want 200", first.StatusCode)
	}

	resp := postReload(t, ts.URL, "wrong-token")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST with wrong token after bucket exhausted: got %d, want 401", resp.StatusCode)
	}
}

// TestReloadAuthDoesNotAffectOtherRoutes verifies that bearer-token auth on
// /-/reload does not bleed into /metrics or /-/healthy.
func TestReloadAuthDoesNotAffectOtherRoutes(t *testing.T) {
	ts := httptest.NewServer(newReloadTestMux(t, "secret-token", 30*time.Second))
	defer ts.Close()

	for _, p := range []string{"/metrics", "/-/healthy"} {
		t.Run(p, func(t *testing.T) {
			resp, _ := getBody(t, ts.URL+p)
			if resp.StatusCode == http.StatusUnauthorized {
				t.Fatalf("auth on /-/reload bled into %s (got 401)", p)
			}
		})
	}
}
