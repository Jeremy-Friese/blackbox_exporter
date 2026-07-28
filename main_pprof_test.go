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

// Tests for pprof isolation: the pprof handlers registered by the
// _ "net/http/pprof" blank import must not be reachable on the main listener
// (port 9115). The fix serves an explicit mux (newMux) instead of
// http.DefaultServeMux, so pprof is absent from the main server. It remains
// available only on the optional, loopback-only --web.debug.addr listener;
// validateDebugAddr enforces that the bind address is loopback-only.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"

	"github.com/prometheus/blackbox_exporter/config"
	"github.com/prometheus/blackbox_exporter/prober"
)

// pprofSignatures are strings that only appear in genuine pprof responses.
// If any appear in a response from the main mux, pprof data is leaking.
var pprofSignatures = []string{
	"Types of profiles available", // /debug/pprof/ index page
	"full goroutine stack dump",   // /debug/pprof/goroutine?debug=2
	"# runtime.MemStats",          // /debug/pprof/heap?debug=1
}

// newTestMux builds the main listener mux the same way run() does, using the
// checked-in good config and no-op logging. routePrefix mirrors the deployed
// default ("/").
func newTestMux(t *testing.T, routePrefix string) *http.ServeMux {
	t.Helper()

	sc := config.NewSafeConfig(prometheus.NewRegistry())
	if err := sc.ReloadConfig("config/testdata/blackbox-good.yml", promslog.NewNopLogger()); err != nil {
		t.Fatalf("failed to load test config: %v", err)
	}

	beURL, err := url.Parse("http://localhost:9115/")
	if err != nil {
		t.Fatalf("failed to parse base URL: %v", err)
	}

	// Buffered so the /-/reload handler (not exercised here) never blocks.
	reloadCh := make(chan chan error, 1)
	counter := prometheus.NewCounter(prometheus.CounterOpts{Name: "test_blackbox_module_unknown_total"})

	return newMux(
		routePrefix,
		reloadCh,
		beURL,
		sc,
		promslog.NewNopLogger(),
		&prober.ResultHistory{},
		0.5,
		counter,
		&promslog.Config{},
		"",
		30*time.Second,
	)
}

// TestMainMuxDoesNotServePprof is the core regression test: the main listener
// must not serve pprof data. newMux registers an explicit
// mux.HandleFunc("/debug/pprof/", http.NotFound) so every /debug/pprof/*
// path returns a clean 404 with no profile data — regardless of routePrefix.
func TestMainMuxDoesNotServePprof(t *testing.T) {
	ts := httptest.NewServer(newTestMux(t, "/"))
	defer ts.Close()

	pprofPaths := []string{
		"/debug/pprof/",
		"/debug/pprof/heap",
		"/debug/pprof/heap?debug=1",
		"/debug/pprof/goroutine",
		"/debug/pprof/goroutine?debug=2",
		"/debug/pprof/cmdline",
		"/debug/pprof/profile",
		"/debug/pprof/symbol",
		"/debug/pprof/trace",
	}

	for _, p := range pprofPaths {
		t.Run(p, func(t *testing.T) {
			resp, body := getBody(t, ts.URL+p)

			// Primary assertion: the explicit guard returns a clean 404.
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("%s: got status %d, want 404 (body: %.120q)", p, resp.StatusCode, body)
			}
			// Defense-in-depth: no pprof content regardless of status.
			for _, sig := range pprofSignatures {
				if strings.Contains(body, sig) {
					t.Fatalf("pprof data leaked on main listener at %s: body contains %q", p, sig)
				}
			}
			if ct := resp.Header.Get("Content-Type"); strings.Contains(ct, "application/octet-stream") {
				t.Fatalf("main listener served a binary profile at %s (Content-Type %q)", p, ct)
			}
		})
	}
}

// TestMainMuxLegitimateRoutesStillWork verifies the fix did not break the
// legitimate endpoints that share the main listener.
func TestMainMuxLegitimateRoutesStillWork(t *testing.T) {
	ts := httptest.NewServer(newTestMux(t, "/"))
	defer ts.Close()

	tests := []struct {
		path       string
		wantStatus int    // 0 means "any non-404"
		wantInBody string // optional substring
	}{
		{path: "/metrics", wantStatus: http.StatusOK, wantInBody: "blackbox_module_unknown_total"},
		{path: "/-/healthy", wantStatus: http.StatusOK, wantInBody: "Healthy"},
		{path: "/config", wantStatus: http.StatusOK, wantInBody: "modules:"},
		{path: "/probe", wantStatus: 0}, // missing target → 400, but route must exist
		{path: "/", wantStatus: http.StatusOK, wantInBody: "Blackbox Exporter"},
	}

	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			resp, body := getBody(t, ts.URL+tc.path)
			if resp.StatusCode == http.StatusNotFound {
				t.Fatalf("legitimate route %s returned 404 (not wired on mux)", tc.path)
			}
			if tc.wantStatus != 0 && resp.StatusCode != tc.wantStatus {
				t.Fatalf("%s: got status %d, want %d (body: %.120q)", tc.path, resp.StatusCode, tc.wantStatus, body)
			}
			if tc.wantInBody != "" && !strings.Contains(body, tc.wantInBody) {
				t.Fatalf("%s: body missing %q; got %.200q", tc.path, tc.wantInBody, body)
			}
		})
	}
}

// TestMainMuxPprof404WithRoutePrefix verifies the /debug/pprof/ 404 guard is
// not accidentally coupled to routePrefix: it fires on the main listener even
// when a non-"/" route prefix is configured.
func TestMainMuxPprof404WithRoutePrefix(t *testing.T) {
	ts := httptest.NewServer(newTestMux(t, "/blackbox"))
	defer ts.Close()

	resp, body := getBody(t, ts.URL+"/debug/pprof/")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("with routePrefix /blackbox, /debug/pprof/ = %d, want 404 (body: %.120q)", resp.StatusCode, body)
	}
	for _, sig := range pprofSignatures {
		if strings.Contains(body, sig) {
			t.Fatalf("pprof data leaked at /debug/pprof/: body contains %q", sig)
		}
	}
}

// TestDebugMuxServesPprof confirms the contrast: pprof IS present on
// http.DefaultServeMux (registered by the blank import). This is what the
// loopback-only --web.debug.addr listener serves, proving the isolation in
// TestMainMuxDoesNotServePprof is meaningful (same binary, different mux).
func TestDebugMuxServesPprof(t *testing.T) {
	ts := httptest.NewServer(http.DefaultServeMux)
	defer ts.Close()

	resp, body := getBody(t, ts.URL+"/debug/pprof/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DefaultServeMux /debug/pprof/ = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(body, "Types of profiles available") {
		t.Fatalf("DefaultServeMux did not serve the pprof index; body: %.200q", body)
	}
}

// TestValidateDebugAddr covers the loopback guard that prevents --web.debug.addr
// from re-exposing pprof on a routable interface.
func TestValidateDebugAddr(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		wantErr bool
	}{
		{name: "ipv4 loopback", addr: "127.0.0.1:6060", wantErr: false},
		{name: "ipv4 loopback other port", addr: "127.0.0.1:0", wantErr: false},
		{name: "ipv4 loopback range", addr: "127.5.5.5:6060", wantErr: false},
		{name: "ipv6 loopback", addr: "[::1]:6060", wantErr: false},
		{name: "all interfaces v4", addr: "0.0.0.0:6060", wantErr: true},
		{name: "all interfaces v6", addr: "[::]:6060", wantErr: true},
		{name: "routable private ip", addr: "192.168.1.5:6060", wantErr: true},
		{name: "routable public ip", addr: "10.0.0.1:9116", wantErr: true},
		{name: "hostname not ip", addr: "localhost:6060", wantErr: true},
		{name: "missing port", addr: "127.0.0.1", wantErr: true},
		{name: "empty", addr: "", wantErr: true},
		{name: "garbage", addr: "not-an-addr", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateDebugAddr(tc.addr)
			if tc.wantErr && err == nil {
				t.Fatalf("validateDebugAddr(%q) = nil, want error", tc.addr)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("validateDebugAddr(%q) = %v, want nil", tc.addr, err)
			}
		})
	}
}

// getBody performs a GET and returns the response and body string.
func getBody(t *testing.T, url string) (*http.Response, string) {
	t.Helper()
	resp, err := http.Get(url) //nolint:noctx
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading body from %s: %v", url, err)
	}
	return resp, string(b)
}
