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

// Tests map to the T3-1 through T3-12 acceptance criteria from the threat model.

package ssrf

import (
	"context"
	"net/url"
	"testing"
)

// denyAll is a Validator with an empty allowlist — every non-hardcoded-blocked
// target is also denied because there are no allowlist entries.
var denyAll, _ = New(nil)

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", raw, err)
	}
	return u
}

func TestNew_EmptyAllowlist(t *testing.T) {
	v, err := New(nil)
	if err != nil {
		t.Fatalf("New(nil) returned error: %v", err)
	}
	if v == nil {
		t.Fatal("New(nil) returned nil validator")
	}
}

func TestNew_ParsedEntries(t *testing.T) {
	v, err := New([]string{"", "203.0.113.0/24", " ", "example.com", "/tmp/app.sock"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(v.allowedCIDRs) != 1 {
		t.Errorf("expected 1 CIDR, got %d", len(v.allowedCIDRs))
	}
	if len(v.allowedHosts) != 1 {
		t.Errorf("expected 1 host, got %d", len(v.allowedHosts))
	}
	if len(v.allowedPaths) != 1 {
		t.Errorf("expected 1 unix path, got %d", len(v.allowedPaths))
	}
}

// --- T3-1: RFC-1918 blocked ---

func TestCheckHost_RFC1918_Blocked(t *testing.T) {
	ctx := context.Background()
	for _, ip := range []string{
		"10.0.0.1", "10.255.255.255",
		"172.16.0.1", "172.31.255.255",
		"192.168.0.1", "192.168.255.255",
	} {
		t.Run(ip, func(t *testing.T) {
			if err := denyAll.CheckHost(ctx, ip); err == nil {
				t.Errorf("expected RFC-1918 IP %q to be blocked", ip)
			}
		})
	}
}

func TestCheckTarget_RFC1918_AllProbers(t *testing.T) {
	ctx := context.Background()
	tests := []struct{ probeType, target string }{
		{"http", "http://10.0.0.1/"},
		{"http", "http://172.16.0.1/"},
		{"http", "http://192.168.1.1/"},
		{"tcp", "10.0.0.1:80"},
		{"tcp", "172.16.0.1:443"},
		{"grpc", "10.0.0.1:50051"},
	}
	for _, tc := range tests {
		t.Run(tc.probeType+"/"+tc.target, func(t *testing.T) {
			if err := denyAll.CheckTarget(ctx, tc.target, tc.probeType); err == nil {
				t.Errorf("expected RFC-1918 target %q to be blocked for prober %q", tc.target, tc.probeType)
			}
		})
	}
}

// --- T3-2: Cloud metadata blocked ---

func TestCheckTarget_CloudMetadata_AllProbers(t *testing.T) {
	ctx := context.Background()
	tests := []struct{ probeType, target string }{
		{"http", "http://169.254.169.254/"},
		{"http", "http://169.254.169.254/latest/meta-data/"},
		{"http", "http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
		{"tcp", "169.254.169.254:80"},
		{"tcp", "169.254.169.254:443"},
		{"grpc", "169.254.169.254:50051"},
		{"dns", "169.254.169.254"},
		{"icmp", "169.254.169.254"},
	}
	for _, tc := range tests {
		t.Run(tc.probeType+"/"+tc.target, func(t *testing.T) {
			if err := denyAll.CheckTarget(ctx, tc.target, tc.probeType); err == nil {
				t.Errorf("expected cloud metadata target %q to be blocked for prober %q", tc.target, tc.probeType)
			}
		})
	}
}

// --- T3-3: Loopback blocked ---

func TestCheckTarget_Loopback(t *testing.T) {
	ctx := context.Background()
	tests := []struct{ probeType, target string }{
		{"http", "http://127.0.0.1/"},
		{"http", "http://127.0.0.1:8080/admin"},
		{"http", "http://127.0.0.1:2379/"},
		{"http", "http://[::1]/"},
		{"tcp", "127.0.0.1:6379"},
		{"tcp", "127.0.0.1:2379"},
		{"tcp", "[::1]:2379"},
		{"grpc", "127.0.0.1:50051"},
	}
	for _, tc := range tests {
		t.Run(tc.probeType+"/"+tc.target, func(t *testing.T) {
			if err := denyAll.CheckTarget(ctx, tc.target, tc.probeType); err == nil {
				t.Errorf("expected loopback target %q to be blocked for prober %q", tc.target, tc.probeType)
			}
		})
	}
}

// --- T3-4: Alternative IP format bypasses ---

func TestParseNormalizedIP_AlternativeForms(t *testing.T) {
	tests := []struct {
		input   string
		wantNil bool
		wantIP  string
	}{
		{"2130706433", false, "127.0.0.1"},       // decimal
		{"0x7f000001", false, "127.0.0.1"},       // hex
		{"0177.0.0.1", false, "127.0.0.1"},       // octal first octet
		{"2852039166", false, "169.254.169.254"}, // decimal metadata IP
		{"127.0.0.1", false, "127.0.0.1"},        // standard (control)
		{"notanip", true, ""},
	}
	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			ip := parseNormalizedIP(tc.input)
			if tc.wantNil {
				if ip != nil {
					t.Errorf("parseNormalizedIP(%q) = %v, want nil", tc.input, ip)
				}
				return
			}
			if ip == nil {
				t.Fatalf("parseNormalizedIP(%q) = nil, want %s", tc.input, tc.wantIP)
			}
			if got := ip.String(); got != tc.wantIP {
				t.Errorf("parseNormalizedIP(%q) = %s, want %s", tc.input, got, tc.wantIP)
			}
		})
	}
}

func TestCheckTarget_AlternativeIPFormats_Blocked(t *testing.T) {
	ctx := context.Background()
	for _, target := range []string{
		"http://2130706433/", // 127.0.0.1 decimal
		"http://0x7f000001/", // 127.0.0.1 hex
		"http://0177.0.0.1/", // 127.0.0.1 octal
		"http://127.1/",      // 127.0.0.1 short 2-octet
		"http://2852039166/", // 169.254.169.254 decimal
	} {
		t.Run(target, func(t *testing.T) {
			if err := denyAll.CheckTarget(ctx, target, "http"); err == nil {
				t.Errorf("expected alternative-format IP %q to be blocked", target)
			}
		})
	}
}

// --- T3-5: IPv6-mapped IPv4 ---

func TestCheckTarget_IPv6MappedIPv4_Blocked(t *testing.T) {
	ctx := context.Background()
	for _, target := range []string{
		"http://[::ffff:127.0.0.1]/",
		"http://[::ffff:7f00:1]/",
		"http://[::ffff:169.254.169.254]/",
		"http://[::ffff:a9fe:a9fe]/",
		"http://[::ffff:10.0.0.1]/",
		"http://[::ffff:a00:1]/",
		"http://[::ffff:192.168.1.1]/",
		"http://[::ffff:c0a8:101]/",
	} {
		t.Run(target, func(t *testing.T) {
			if err := denyAll.CheckTarget(ctx, target, "http"); err == nil {
				t.Errorf("expected IPv6-mapped IPv4 %q to be blocked", target)
			}
		})
	}
}

// --- T3-6: Redirect re-validation ---

func TestCheckRedirectURL_BlockedDestination(t *testing.T) {
	ctx := context.Background()
	blocked := []string{
		"http://169.254.169.254/",
		"http://127.0.0.1/",
		"http://10.0.0.1/",
		"http://192.168.1.1/",
		"http://[::1]/",
	}
	for _, raw := range blocked {
		t.Run(raw, func(t *testing.T) {
			u := mustParseURL(t, raw)
			if err := denyAll.CheckRedirectURL(ctx, u); err == nil {
				t.Errorf("expected redirect to %q to be blocked", raw)
			}
		})
	}
}

func TestCheckRedirectURL_AllowedDestination(t *testing.T) {
	ctx := context.Background()
	v, _ := New([]string{"203.0.113.0/24"})
	u := mustParseURL(t, "http://203.0.113.5/path")
	if err := v.CheckRedirectURL(ctx, u); err != nil {
		t.Errorf("expected allowlisted redirect destination to be permitted: %v", err)
	}
}

// --- T3-8: Unix socket paths ---

func TestCheckUnixPath_DangerousPaths_Blocked(t *testing.T) {
	for _, path := range []string{
		"/var/run/docker.sock",
		"/run/docker.sock",
		"/run/containerd/containerd.sock",
		"/run/kubelet.sock",
		"/run/kubelet",
		"/var/lib/kubelet/device-plugins/kubelet.sock",
		"/proc/self/fd/0",
		"/proc/1/fd/4",
		"/sys/class/net",
		"/dev/null",
	} {
		t.Run(path, func(t *testing.T) {
			if err := denyAll.CheckUnixPath(path); err == nil {
				t.Errorf("expected unix path %q to be blocked", path)
			}
		})
	}
}

func TestCheckUnixPath_RelativePath_Rejected(t *testing.T) {
	if err := denyAll.CheckUnixPath("relative/path.sock"); err == nil {
		t.Error("expected relative unix path to be rejected")
	}
}

func TestCheckUnixPath_AllowlistedPath_Permitted(t *testing.T) {
	v, _ := New([]string{"/tmp/my-app.sock"})
	if err := v.CheckUnixPath("/tmp/my-app.sock"); err != nil {
		t.Errorf("expected allowlisted unix path to be permitted: %v", err)
	}
}

func TestCheckUnixPath_NonAllowlisted_Blocked(t *testing.T) {
	v, _ := New([]string{"/tmp/my-app.sock"})
	if err := v.CheckUnixPath("/tmp/other.sock"); err == nil {
		t.Error("expected non-allowlisted unix path to be blocked")
	}
}

// TestCheckUnixPath_DotDotTraversal_Blocked verifies that a path using ..
// sequences cannot escape an allowlisted directory into a blocked location.
// Confirmed bypass before filepath.Clean fix: /tmp/myapp/../../../var/run/docker.sock
// would pass prefix checks but resolve to /var/run/docker.sock at dial time.
func TestCheckUnixPath_DotDotTraversal_Blocked(t *testing.T) {
	v, _ := New([]string{"/tmp/myapp/"})
	if err := v.CheckUnixPath("/tmp/myapp/../../../var/run/docker.sock"); err == nil {
		t.Error("expected path traversal via .. to be blocked after filepath.Clean")
	}
}

func TestCheckUnixPath_DotDotTraversal_VariousTargets(t *testing.T) {
	v, _ := New([]string{"/tmp/myapp/"})
	traversals := []string{
		"/tmp/myapp/../../../var/run/docker.sock",
		"/tmp/myapp/../../proc/self/fd/0",
		"/tmp/myapp/../../../run/containerd/containerd.sock",
	}
	for _, path := range traversals {
		t.Run(path, func(t *testing.T) {
			if err := v.CheckUnixPath(path); err == nil {
				t.Errorf("expected path traversal %q to be blocked", path)
			}
		})
	}
}

func TestCheckTarget_UnixSocket_DangerousPaths(t *testing.T) {
	ctx := context.Background()
	for _, path := range []string{
		"/var/run/docker.sock",
		"/run/containerd/containerd.sock",
		"/proc/self/fd/0",
	} {
		t.Run(path, func(t *testing.T) {
			if err := denyAll.CheckTarget(ctx, path, "unix"); err == nil {
				t.Errorf("expected unix socket path %q to be blocked via CheckTarget", path)
			}
		})
	}
}

// --- T3-9: Allowed targets succeed (regression) ---
// Uses RFC-5737 TEST-NET-3 (203.0.113.0/24) — non-routable, safe for unit tests.

func TestCheckTarget_AllowedCIDR_Permitted(t *testing.T) {
	ctx := context.Background()
	v, _ := New([]string{"203.0.113.0/24"})
	tests := []struct{ probeType, target string }{
		{"http", "http://203.0.113.5/"},
		{"tcp", "203.0.113.5:80"},
		{"grpc", "203.0.113.5:50051"},
		{"icmp", "203.0.113.5"},
		{"dns", "203.0.113.5"},
	}
	for _, tc := range tests {
		t.Run(tc.probeType+"/"+tc.target, func(t *testing.T) {
			if err := v.CheckTarget(ctx, tc.target, tc.probeType); err != nil {
				t.Errorf("expected allowlisted target %q to be permitted: %v", tc.target, err)
			}
		})
	}
}

func TestCheckTarget_DenyAll_PublicIP_Blocked(t *testing.T) {
	ctx := context.Background()
	// With an empty allowlist, even non-RFC-1918 public IPs are denied.
	if err := denyAll.CheckTarget(ctx, "http://203.0.113.5/", "http"); err == nil {
		t.Error("expected deny-all validator to block non-allowlisted public IP")
	}
}

// --- T3-10: RFC-6598 shared address space ---

func TestCheckTarget_RFC6598_Blocked(t *testing.T) {
	ctx := context.Background()
	for _, target := range []string{
		"http://100.64.0.1/",
		"http://100.64.0.100/",
		"http://100.127.255.255/",
	} {
		t.Run(target, func(t *testing.T) {
			if err := denyAll.CheckTarget(ctx, target, "http"); err == nil {
				t.Errorf("expected RFC-6598 target %q to be blocked", target)
			}
		})
	}
}

// --- IPv6 loopback ---

func TestCheckTarget_IPv6Loopback_Blocked(t *testing.T) {
	ctx := context.Background()
	tests := []struct{ probeType, target string }{
		{"http", "http://[::1]/"},
		{"http", "http://[::1]:8080/"},
		{"http", "http://[0:0:0:0:0:0:0:1]/"},
		{"tcp", "[::1]:6379"},
	}
	for _, tc := range tests {
		t.Run(tc.target, func(t *testing.T) {
			if err := denyAll.CheckTarget(ctx, tc.target, tc.probeType); err == nil {
				t.Errorf("expected IPv6 loopback %q to be blocked", tc.target)
			}
		})
	}
}

// --- IPv6 ULA ---

func TestCheckTarget_IPv6ULA_Blocked(t *testing.T) {
	ctx := context.Background()
	for _, target := range []string{
		"http://[fc00::1]/",
		"http://[fd00::1]/",
		"http://[fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]/",
	} {
		t.Run(target, func(t *testing.T) {
			if err := denyAll.CheckTarget(ctx, target, "http"); err == nil {
				t.Errorf("expected IPv6 ULA %q to be blocked", target)
			}
		})
	}
}

// --- Context storage ---

func TestWithContext_RoundTrip(t *testing.T) {
	ctx := context.Background()
	ctx = WithContext(ctx, denyAll)
	got := FromContext(ctx)
	if got != denyAll {
		t.Error("FromContext did not return the validator stored by WithContext")
	}
}

func TestFromContext_NoValidator(t *testing.T) {
	ctx := context.Background()
	if got := FromContext(ctx); got != nil {
		t.Errorf("FromContext on empty context returned non-nil: %v", got)
	}
}

// --- alwaysBlocked — cannot be overridden by AllowedTargets ---

// TestAlwaysBlocked_NotOverrideable verifies that targets in the alwaysBlocked
// tier (cloud IMDS, IPv6 link-local, AWS IPv6 IMDS) cannot be permitted even
// when an operator explicitly adds them to target_allowlist.
func TestAlwaysBlocked_NotOverrideable(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		desc          string
		allowedTarget string
		probeTarget   string
		probeType     string
	}{
		{
			desc:          "169.254.169.254 always blocked even if allowlisted",
			allowedTarget: "169.254.0.0/16",
			probeTarget:   "http://169.254.169.254/",
			probeType:     "http",
		},
		{
			desc:          "AWS IPv6 IMDS fd00:ec2::254 always blocked even if allowlisted",
			allowedTarget: "fd00:ec2::/32",
			probeTarget:   "http://[fd00:ec2::254]/",
			probeType:     "http",
		},
		{
			desc:          "fe80::1 always blocked even if allowlisted",
			allowedTarget: "fe80::/10",
			probeTarget:   "http://[fe80::1]/",
			probeType:     "http",
		},
	}
	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			v, _ := New([]string{tc.allowedTarget})
			if err := v.CheckTarget(ctx, tc.probeTarget, tc.probeType); err == nil {
				t.Errorf("%s: expected alwaysBlocked target to be denied even with allowlist entry %q", tc.desc, tc.allowedTarget)
			}
		})
	}
}

// --- T3-12: DNS rebinding — known limitation ---
//
// KNOWN LIMITATION: CheckHost resolves the hostname once before validation.
// A DNS rebinding attack returns an allowed IP on the first resolution, then
// switches the record to a blocked IP (e.g. 169.254.169.254) before the TCP
// connection is established. The validation pass sees the allowed IP and
// permits the probe; the actual connection reaches the blocked IP.
//
// This cannot be closed at the application layer without a custom net.Dialer
// that re-resolves and re-validates inside DialContext on every connection.
// That is out of scope for this fix.
//
// Recommended mitigation: NetworkPolicy denying egress from the blackbox pod
// to 169.254.0.0/16, RFC-1918, and 100.64.0.0/10 at the network layer.
func TestCheckHost_DNSRebinding_KnownLimitation(t *testing.T) {
	t.Skip("DNS rebinding TOCTOU window is a known application-layer limitation — see T3-12 and validator.go CheckHost comment for the recommended network-layer mitigation")
}
