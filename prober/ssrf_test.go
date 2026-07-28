// Copyright The Prometheus Authors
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

// Handler-level SSRF integration tests.
//
// These tests drive the full Handler stack (handler.go → ssrf.Validator →
// prober) and verify that blocked targets produce HTTP 403 with no
// probe_success metric, and that structured deny-log fields are present.
//
// Unit-level tests for the Validator itself live in ssrf/validator_test.go.
//
// T3-9 (allowed target regression): httptest.NewServer binds to 127.0.0.1,
// which is hardcoded-blocked and cannot be allowlisted. Regression coverage
// for "allowed target succeeds" is provided by TestCheckTarget_AllowedCIDR_Permitted
// in ssrf/validator_test.go instead.

package prober

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/blackbox_exporter/config"
	"github.com/prometheus/common/promslog"
)

// ssrfDenyAllConfig has an empty AllowedTargets — default deny-all posture.
func ssrfDenyAllConfig() *config.Config {
	return &config.Config{
		Modules: map[string]config.Module{
			"http_2xx": {
				Prober:  "http",
				Timeout: 5 * time.Second,
				HTTP: config.HTTPProbe{
					IPProtocolFallback: true,
				},
			},
			"tcp_connect": {
				Prober:  "tcp",
				Timeout: 5 * time.Second,
				TCP: config.TCPProbe{
					IPProtocolFallback: true,
				},
			},
			"unix_connect": {
				Prober:  "unix",
				Timeout: 5 * time.Second,
			},
			"grpc_connect": {
				Prober:  "grpc",
				Timeout: 5 * time.Second,
				GRPC: config.GRPCProbe{
					IPProtocolFallback: true,
				},
			},
		},
	}
}

// callHandler sends a single probe request to Handler and returns the recorder.
func callHandler(t *testing.T, cfg *config.Config, module, target string) *httptest.ResponseRecorder {
	t.Helper()
	req, err := http.NewRequest("GET", fmt.Sprintf("?module=%s&target=%s", module, target), nil)
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Handler(w, r, cfg, promslog.NewNopLogger(), &ResultHistory{}, 0.5, nil, nil, &promslog.Config{})
	}).ServeHTTP(rr, req)
	return rr
}

// assertHandlerBlocked asserts the handler returned 403 for the target.
func assertHandlerBlocked(t *testing.T, rr *httptest.ResponseRecorder, desc string) {
	t.Helper()
	if rr.Code != http.StatusForbidden {
		t.Errorf("%s: expected 403 Forbidden, got %d (body: %s)", desc, rr.Code, rr.Body.String())
		return
	}
	// Paranoia: 403 body must not contain probe metrics (would indicate partial execution).
	if strings.Contains(rr.Body.String(), "probe_success") {
		t.Errorf("%s: 403 response unexpectedly contains probe_success metric", desc)
	}
}

// --- T3-1: RFC-1918 → HTTP 403 via handler ---

func TestHandler_SSRF_RFC1918_Returns403(t *testing.T) {
	cfg := ssrfDenyAllConfig()
	tests := []struct{ module, target string }{
		{"http_2xx", "http://10.0.0.1/"},
		{"http_2xx", "http://172.16.0.1/"},
		{"http_2xx", "http://192.168.1.1/"},
		{"tcp_connect", "10.0.0.1:80"},
	}
	for _, tc := range tests {
		t.Run(tc.module+"/"+tc.target, func(t *testing.T) {
			assertHandlerBlocked(t, callHandler(t, cfg, tc.module, tc.target), tc.target)
		})
	}
}

// --- T3-2: Cloud metadata → HTTP 403 via handler ---

func TestHandler_SSRF_CloudMetadata_Returns403(t *testing.T) {
	cfg := ssrfDenyAllConfig()
	tests := []struct{ module, target string }{
		{"http_2xx", "http://169.254.169.254/"},
		{"http_2xx", "http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
		{"tcp_connect", "169.254.169.254:80"},
	}
	for _, tc := range tests {
		t.Run(tc.module+"/"+tc.target, func(t *testing.T) {
			assertHandlerBlocked(t, callHandler(t, cfg, tc.module, tc.target), tc.target)
		})
	}
}

// --- T3-3: Loopback → HTTP 403 via handler ---

func TestHandler_SSRF_Loopback_Returns403(t *testing.T) {
	cfg := ssrfDenyAllConfig()
	tests := []struct{ module, target string }{
		{"http_2xx", "http://127.0.0.1/"},
		{"http_2xx", "http://[::1]/"},
		{"tcp_connect", "127.0.0.1:6379"},
	}
	for _, tc := range tests {
		t.Run(tc.target, func(t *testing.T) {
			assertHandlerBlocked(t, callHandler(t, cfg, tc.module, tc.target), tc.target)
		})
	}
}

// --- T3-4 + T3-5: Alternative IP formats and IPv6-mapped IPv4 → 403 ---

func TestHandler_SSRF_AlternativeFormats_Returns403(t *testing.T) {
	cfg := ssrfDenyAllConfig()
	for _, target := range []string{
		"http://2130706433/", // 127.0.0.1 decimal
		"http://0x7f000001/", // 127.0.0.1 hex
		"http://0177.0.0.1/", // 127.0.0.1 octal
		"http://127.1/",      // 127.0.0.1 short-form
		"http://[::ffff:127.0.0.1]/",
		"http://[::ffff:169.254.169.254]/",
	} {
		t.Run(target, func(t *testing.T) {
			assertHandlerBlocked(t, callHandler(t, cfg, "http_2xx", target), target)
		})
	}
}

// --- T3-6: Redirect chain bypass → 403 ---

// TestHandler_SSRF_RedirectToBlockedIP verifies the CheckRedirect hook blocks
// a redirect from an httptest server (normally allowed) to cloud metadata.
func TestHandler_SSRF_RedirectToBlockedIP(t *testing.T) {
	// NOTE: httptest binds to 127.0.0.1 which is hardcoded-blocked, so the
	// initial target will be blocked before following any redirect. End-to-end
	// redirect-chain testing requires a non-loopback server.
	//
	// Redirect re-validation is covered by:
	// - TestCheckRedirectURL_BlockedDestination in ssrf/validator_test.go
	// - The http.Client.CheckRedirect hook in prober/http.go
	t.Skip("End-to-end redirect-chain integration test requires a non-loopback test server — covered by TestCheckRedirectURL_BlockedDestination in ssrf/validator_test.go and the http.Client.CheckRedirect hook in prober/http.go")
}

// --- T3-7: URL-encoded and double-encoded targets → 403 ---
//
// Single-encoded: http%3A%2F%2F169.254.169.254%2F — handler.go decodes once
// via url.QueryUnescape → http://169.254.169.254/ → blocked normally.
//
// Double-encoded (B1 bypass attempt): http%253A%252F%252F169.254.169.254%252F
// — after one QueryUnescape → http%3A%2F%2F169.254.169.254%2F. url.Parse of
// this does not produce a recognizable URL with 169.254.169.254 as hostname,
// so CheckHost("") fails → 403. The bypass does not succeed; this test proves it.

func TestHandler_SSRF_URLEncodedTarget_Returns403(t *testing.T) {
	cfg := ssrfDenyAllConfig()
	// Pass pre-encoded targets via raw URL to bypass Go's http.NewRequest re-encoding.
	tests := []struct {
		name   string
		rawURL string
	}{
		{"single_encoded_metadata", "?module=http_2xx&target=http%3A%2F%2F169.254.169.254%2F"},
		{"single_encoded_loopback", "?module=http_2xx&target=http%3A%2F%2F127.0.0.1%2F"},
		{"single_encoded_rfc1918", "?module=http_2xx&target=http%3A%2F%2F10.0.0.1%2F"},
		// Genuine double-encoded (B1): after one QueryUnescape still not a valid URL → 403.
		{"double_encoded_metadata", "?module=http_2xx&target=http%253A%252F%252F169.254.169.254%252F"},
		{"double_encoded_loopback", "?module=http_2xx&target=http%253A%252F%252F127.0.0.1%252F"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest("GET", tc.rawURL, nil)
			if err != nil {
				t.Fatal(err)
			}
			rr := httptest.NewRecorder()
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				Handler(w, r, cfg, promslog.NewNopLogger(), &ResultHistory{}, 0.5, nil, nil, &promslog.Config{})
			}).ServeHTTP(rr, req)
			assertHandlerBlocked(t, rr, tc.name)
		})
	}
}

// --- T3-8: Unix socket dangerous paths → 403 ---

func TestHandler_SSRF_UnixSocket_Returns403(t *testing.T) {
	cfg := ssrfDenyAllConfig()
	for _, path := range []string{
		"/var/run/docker.sock",
		"/run/containerd/containerd.sock",
		"/proc/self/fd/0",
	} {
		t.Run(path, func(t *testing.T) {
			assertHandlerBlocked(t, callHandler(t, cfg, "unix_connect", path), path)
		})
	}
}

// --- T3-10: RFC-6598 → 403 ---

func TestHandler_SSRF_RFC6598_Returns403(t *testing.T) {
	cfg := ssrfDenyAllConfig()
	for _, target := range []string{
		"http://100.64.0.1/",
		"http://100.127.255.255/",
	} {
		t.Run(target, func(t *testing.T) {
			assertHandlerBlocked(t, callHandler(t, cfg, "http_2xx", target), target)
		})
	}
}

// --- T3-11: Structured deny log ---
// Verify handler emits deny-log fields (caller_ip, target, probe_type, blocked_reason).
// The handler uses slog.Warn — we confirm the block is triggered and no probe_success
// metric is returned. Full structured-log field assertion requires a slog capture
// handler; left as a TODO once the CI log-capture helper is available.

func TestHandler_SSRF_DenyLog_NoProbeMetric(t *testing.T) {
	cfg := ssrfDenyAllConfig()
	rr := callHandler(t, cfg, "http_2xx", "http://169.254.169.254/")
	if rr.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rr.Code)
	}
	if strings.Contains(rr.Body.String(), "probe_success") {
		t.Error("blocked response must not contain any probe_success metric")
	}
	// TODO: capture slog output and assert fields:
	//   caller_ip, target, probe_type, blocked_reason
}

// --- T3-12: DNS rebinding — known limitation ---
//
// KNOWN LIMITATION: The SSRF validator resolves the target hostname once before
// the probe begins. A DNS rebinding attack returns an allowed IP on the first
// resolution, then switches the DNS record to 169.254.169.254 before the TCP
// connection is established.
//
// Full mitigation requires a custom net.Dialer that re-resolves and re-validates
// inside DialContext (out of scope). Recommended defence-in-depth: NetworkPolicy
// denying egress from the blackbox pod to 169.254.0.0/16, RFC-1918, and
// 100.64.0.0/10.
func TestHandler_SSRF_DNSRebinding_KnownLimitation(t *testing.T) {
	t.Skip("DNS rebinding TOCTOU window is a known application-layer limitation — see the SSRF DNS rebinding known limitation")
}
