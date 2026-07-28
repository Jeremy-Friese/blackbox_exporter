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

// Package ssrf provides SSRF target validation for the blackbox exporter /probe
// endpoint.  It enforces two layers of protection:
//
//  1. An unconditional deny list (alwaysBlocked) covering cloud metadata
//     endpoints (169.254.0.0/16, fe80::/10) and the "this" network.  These
//     cannot be overridden by any operator configuration.
//
//  2. An operator-configurable allowlist.  Targets that are not in alwaysBlocked
//     are further restricted to entries in AllowedTargets (CIDRs or hostnames).
//     RFC-1918, loopback, and similar ranges are denied by default but CAN be
//     allowlisted (e.g. for internal service monitoring).  An empty AllowedTargets
//     slice denies all non-always-blocked targets as well.
//
// Call New to build a Validator from the operator allowlist, then call
// CheckTarget before passing control to any prober.  Store the Validator in a
// request context with WithContext so the HTTP prober can re-validate redirect
// destinations without changing the ProbeFn signature.
package ssrf

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// alwaysBlocked contains CIDRs that are unconditionally denied regardless of
// AllowedTargets.  These map to the highest-severity SSRF targets: cloud
// metadata services (IMDS) and IPv6 link-local.  They cannot be overridden by
// operator configuration.
var alwaysBlocked = mustParseCIDRs([]string{
	"169.254.0.0/16", // Link-local / cloud instance metadata (AWS IMDS, GCP, Azure)
	"fe80::/10",      // IPv6 link-local (cloud metadata equivalent)
	"fd00:ec2::/32",  // AWS EC2 IPv6 IMDS (fd00:ec2::254) — must not be allowlistable
})

// defaultBlocked contains CIDRs that are denied when the target does not
// appear in AllowedTargets.  Unlike alwaysBlocked, these CAN be overridden by
// adding them (or a containing range) to AllowedTargets — for example to allow
// the exporter to probe internal services on RFC-1918 addresses.
var defaultBlocked = mustParseCIDRs([]string{
	"0.0.0.0/8",      // "This" network / IPv4 unspecified (RFC-1122)
	"10.0.0.0/8",     // RFC-1918 private
	"100.64.0.0/10",  // RFC-6598 shared address (carrier-grade NAT)
	"127.0.0.0/8",    // IPv4 loopback
	"172.16.0.0/12",  // RFC-1918 private
	"192.168.0.0/16", // RFC-1918 private
	"::/128",         // IPv6 unspecified address
	"::1/128",        // IPv6 loopback
	"fc00::/7",       // IPv6 unique local (ULA)
	"::ffff:0:0/96",  // IPv4-mapped IPv6 (prevents ::ffff:10.x bypass when 10/8 is not allowlisted)
})

// blockedUnixPrefixes lists socket/device paths that are always forbidden via
// the unix prober.  This list is independent of AllowedTargets.
var blockedUnixPrefixes = []string{
	"/proc/",
	"/sys/",
	"/dev/",
	"/var/run/docker.sock",
	"/run/docker.sock",
	"/run/containerd/",
	"/run/kubelet",
	"/var/lib/kubelet/",
}

// contextKey is an unexported type to prevent collisions in context.WithValue.
type contextKey struct{}

var key = contextKey{}

// Validator enforces the SSRF policy for a single probe request.
type Validator struct {
	allowedCIDRs []*net.IPNet
	allowedHosts []string
	allowedPaths []string
}

// New builds a Validator from the operator-supplied allowlist strings.
// Each entry must be one of:
//   - A CIDR notation range ("203.0.113.0/24", "2001:db8::/32")
//   - A unix socket path starting with "/" ("/run/myapp/probe.sock")
//   - A hostname or bare IP ("example.com", "203.0.113.5")
//
// Entries in alwaysBlocked are ignored even if listed here — those ranges
// cannot be permitted.
func New(allowedTargets []string) (*Validator, error) {
	v := &Validator{}
	for _, t := range allowedTargets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "/") {
			v.allowedPaths = append(v.allowedPaths, t)
			continue
		}
		if _, cidr, err := net.ParseCIDR(t); err == nil {
			v.allowedCIDRs = append(v.allowedCIDRs, cidr)
			continue
		}
		// Bare IP (no prefix length) — promote to /32 or /128 so checkIP finds it.
		if ip := net.ParseIP(t); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			v.allowedCIDRs = append(v.allowedCIDRs, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		v.allowedHosts = append(v.allowedHosts, strings.ToLower(t))
	}
	return v, nil
}

// WithContext stores v in ctx so that the HTTP prober's redirect hook can
// retrieve it without changing the ProbeFn signature.
func WithContext(ctx context.Context, v *Validator) context.Context {
	return context.WithValue(ctx, key, v)
}

// FromContext retrieves the Validator stored by WithContext.  Returns nil if
// no Validator was stored; callers must guard against nil.
func FromContext(ctx context.Context) *Validator {
	v, _ := ctx.Value(key).(*Validator)
	return v
}

// CheckTarget is the primary entry point called before any probe dial.
// For "unix" probes it validates the socket path; for all others it validates
// the host portion of the target.
func (v *Validator) CheckTarget(ctx context.Context, target, probeType string) error {
	switch probeType {
	case "unix":
		return v.CheckUnixPath(target)
	case "http", "websocket":
		// The HTTP prober prepends "http://" when there is no scheme, so we
		// must tolerate a scheme-less target here.
		if !strings.Contains(target, "://") {
			target = "http://" + target
		}
		u, err := url.Parse(target)
		if err != nil {
			return fmt.Errorf("invalid target URL: %w", err)
		}
		return v.CheckHost(ctx, u.Hostname())
	case "tcp", "grpc":
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			host = target // no port present
		}
		return v.CheckHost(ctx, host)
	default:
		// dns, icmp, and any future probers: target is a hostname or bare IP,
		// optionally with a port.
		host := target
		if h, _, err := net.SplitHostPort(target); err == nil {
			host = h
		}
		return v.CheckHost(ctx, host)
	}
}

// CheckRedirectURL re-validates a redirect destination URL.  It is wired into
// http.Client.CheckRedirect so that every hop in a redirect chain is validated
// against the allowlist — the most common SSRF redirect-chain bypass vector.
func (v *Validator) CheckRedirectURL(ctx context.Context, u *url.URL) error {
	return v.CheckHost(ctx, u.Hostname())
}

// CheckHost resolves host to IP addresses and validates each against the
// unconditional deny list and then the operator allowlist.
//
// Hostname resolution occurs before the allowlist check to close the window
// where a name is validated but resolves to a different IP at dial time.  Full
// DNS-rebinding protection (race between resolve and connect) is a known
// limitation and is documented in the test suite.
func (v *Validator) CheckHost(ctx context.Context, host string) error {
	// Fast path: if host is already an IP string, skip DNS.
	if ip := parseNormalizedIP(host); ip != nil {
		return v.checkIP(ip, host)
	}

	addrs, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return fmt.Errorf("failed to resolve host %q: %w", host, err)
	}

	// Step 1: apply unconditional blocks to every resolved IP.
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		if err := checkAlwaysBlocked(ip, addr); err != nil {
			return fmt.Errorf("host %q blocked: %w", host, err)
		}
	}

	// Step 2: check allowlist.
	//   - If the hostname itself is in allowedHosts → allow (all addrs already
	//     cleared alwaysBlocked above).
	//   - ALL resolved IPs must be in an allowed CIDR — a single non-allowed IP
	//     in a multi-address response is enough to reject the host.  This closes
	//     the mixed-DNS-answer vector where an attacker returns one allowlisted
	//     IP and one internal IP; the connection could land on either.
	if v.isAllowedHost(host) {
		return nil
	}
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		if !v.ipInAllowedCIDR(ip) {
			if err := checkDefaultBlocked(ip, addr); err != nil {
				return fmt.Errorf("host %q blocked by default (add to target_allowlist to permit): %w", host, err)
			}
			return fmt.Errorf("host %q is not in the target allowlist (resolved to %s)", host, addr)
		}
	}
	return nil
}

// CheckUnixPath validates a unix socket path against the unconditional block
// list and the operator's allowed-paths list.
func (v *Validator) CheckUnixPath(target string) error {
	if !strings.HasPrefix(target, "/") {
		return fmt.Errorf("unix socket path must be absolute, got %q", target)
	}
	// Clean before any prefix check to prevent path traversal bypasses such as
	// /allowed/../../../var/run/docker.sock resolving past the allowed prefix.
	target = filepath.Clean(target)
	for _, prefix := range blockedUnixPrefixes {
		stripped := strings.TrimSuffix(prefix, "/")
		if target == stripped || strings.HasPrefix(target, prefix) {
			return fmt.Errorf("unix socket path %q is in a blocked location", target)
		}
	}
	for _, allowed := range v.allowedPaths {
		if target == allowed || strings.HasPrefix(target, strings.TrimSuffix(allowed, "/")+"/") {
			return nil
		}
	}
	return fmt.Errorf("unix socket path %q is not in the allowed paths", target)
}

// checkIP validates a pre-parsed IP (not a hostname) against both block lists
// and then the allowlist.
func (v *Validator) checkIP(ip net.IP, label string) error {
	if err := checkAlwaysBlocked(ip, label); err != nil {
		return err
	}
	// Check allowlist first — if the IP is explicitly permitted, skip defaultBlocked.
	if v.ipInAllowedCIDR(ip) {
		return nil
	}
	// Apply default blocks.
	if err := checkDefaultBlocked(ip, label); err != nil {
		return fmt.Errorf("%w (add to target_allowlist to permit)", err)
	}
	// Not in any block list but also not in allowlist.
	return fmt.Errorf("target %q is not in the target allowlist", label)
}

// checkAlwaysBlocked returns an error if ip falls within alwaysBlocked.
// Both the IPv4 and IPv4-mapped-IPv6 forms are checked so that addresses like
// ::ffff:169.254.0.1 are correctly caught by the IPv4 CIDR 169.254.0.0/16.
func checkAlwaysBlocked(ip net.IP, label string) error {
	ip4 := ip.To4()
	ip16 := ip.To16()
	for _, cidr := range alwaysBlocked {
		if (ip4 != nil && cidr.Contains(ip4)) || cidr.Contains(ip16) {
			return fmt.Errorf("target %q is in unconditionally blocked range %s", label, cidr)
		}
	}
	return nil
}

// checkDefaultBlocked returns an error if ip falls within defaultBlocked.
// Callers should check the allowlist before calling this function.
func checkDefaultBlocked(ip net.IP, label string) error {
	ip4 := ip.To4()
	ip16 := ip.To16()
	for _, cidr := range defaultBlocked {
		if (ip4 != nil && cidr.Contains(ip4)) || cidr.Contains(ip16) {
			return fmt.Errorf("target %q is in blocked range %s", label, cidr)
		}
	}
	return nil
}

// ipInAllowedCIDR returns true if ip is covered by any operator-configured
// CIDR.  Both IPv4 and IPv6 forms are tested.
func (v *Validator) ipInAllowedCIDR(ip net.IP) bool {
	ip4 := ip.To4()
	ip16 := ip.To16()
	for _, cidr := range v.allowedCIDRs {
		if (ip4 != nil && cidr.Contains(ip4)) || cidr.Contains(ip16) {
			return true
		}
	}
	return false
}

// isAllowedHost returns true if host (case-insensitive) is in allowedHosts.
func (v *Validator) isAllowedHost(host string) bool {
	return slices.Contains(v.allowedHosts, strings.ToLower(host))
}

// parseNormalizedIP parses both standard and non-standard IP representations:
//   - Standard dotted-decimal, IPv6, IPv4-mapped-IPv6 (net.ParseIP)
//   - Hex integer:      0x7f000001  → 127.0.0.1
//   - Decimal integer:  2130706433  → 127.0.0.1
//   - Dotted-octal:     0177.0.0.1  → 127.0.0.1
//
// Many OS libc resolvers (getaddrinfo) and some HTTP clients accept these
// alternate forms, so a naive string check on the raw target is bypassable.
func parseNormalizedIP(s string) net.IP {
	if ip := net.ParseIP(s); ip != nil {
		return ip
	}
	if normalized := normalizeIPString(s); normalized != s {
		return net.ParseIP(normalized)
	}
	return nil
}

func normalizeIPString(s string) string {
	lower := strings.ToLower(s)

	// Hex integer: 0x7f000001
	if strings.HasPrefix(lower, "0x") {
		n, err := strconv.ParseUint(lower[2:], 16, 32)
		if err == nil {
			return uint32ToDottedDecimal(uint32(n))
		}
	}

	// Pure decimal integer (no dots or colons): 2130706433
	if !strings.Contains(s, ".") && !strings.Contains(s, ":") {
		n, err := strconv.ParseUint(s, 10, 32)
		if err == nil {
			return uint32ToDottedDecimal(uint32(n))
		}
	}

	// Dotted notation with possible octal octets: 0177.0.0.1
	parts := strings.Split(s, ".")
	if len(parts) == 4 {
		var octets [4]byte
		hasOctal := false
		for i, p := range parts {
			isOctalCandidate := len(p) > 1 && strings.HasPrefix(p, "0") && !strings.HasPrefix(strings.ToLower(p), "0x")
			if isOctalCandidate {
				n, err := strconv.ParseUint(p, 8, 8)
				if err != nil {
					return s // not valid octal; return unchanged
				}
				octets[i] = byte(n)
				hasOctal = true
			} else {
				n, err := strconv.ParseUint(p, 10, 8)
				if err != nil {
					return s
				}
				octets[i] = byte(n)
			}
		}
		if hasOctal {
			return fmt.Sprintf("%d.%d.%d.%d", octets[0], octets[1], octets[2], octets[3])
		}
	}

	return s
}

func uint32ToDottedDecimal(n uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", (n>>24)&0xff, (n>>16)&0xff, (n>>8)&0xff, n&0xff)
}

func mustParseCIDRs(cidrs []string) []*net.IPNet {
	result := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, cidr, err := net.ParseCIDR(c)
		if err != nil {
			panic(fmt.Sprintf("ssrf: invalid hardcoded CIDR %q: %v", c, err))
		}
		result = append(result, cidr)
	}
	return result
}
