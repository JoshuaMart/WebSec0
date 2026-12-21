package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/JoshuaMart/websec0/internal/config"
	"github.com/JoshuaMart/websec0/internal/history"
	"github.com/JoshuaMart/websec0/internal/safehttp"
	"github.com/JoshuaMart/websec0/internal/scan"
	"github.com/JoshuaMart/websec0/internal/scanner"
)

// fakeScanner is the in-memory ScanService used by API tests. It avoids
// the real DNS + probe pipeline entirely.
type fakeScanner struct {
	runFunc     func(context.Context, scanner.Request) (*scan.Result, error)
	store       map[string]*scan.Result
	historyList []history.Entry
}

func (f *fakeScanner) Run(ctx context.Context, req scanner.Request) (*scan.Result, error) {
	if f.runFunc == nil {
		return &scan.Result{ID: "stub", Host: req.Host, Port: req.Port}, nil
	}
	return f.runFunc(ctx, req)
}

func (f *fakeScanner) Get(id string) (*scan.Result, bool) {
	r, ok := f.store[id]
	return r, ok
}

func (f *fakeScanner) History(limit int) []history.Entry {
	if limit > 0 && limit < len(f.historyList) {
		return f.historyList[:limit]
	}
	return f.historyList
}

func newTestServer(t *testing.T, s ScanService) *httptest.Server {
	t.Helper()
	r := NewRouter(Deps{
		Scanner: s,
		Config:  config.Defaults(),
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return srv
}

func postScan(t *testing.T, srv *httptest.Server, body string) *http.Response {
	t.Helper()
	resp, err := http.Post(srv.URL+"/api/v1/scan", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func readErrorCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	var body errorBody
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return body.Error.Code
}

func TestScanPost_RejectsInvalidJSON(t *testing.T) {
	srv := newTestServer(t, &fakeScanner{})
	resp := postScan(t, srv, "{not json")
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status: got %d, want 400", resp.StatusCode)
	}
	if code := readErrorCode(t, resp); code != "invalid_json" {
		t.Errorf("code: got %s, want invalid_json", code)
	}
}

func TestScanPost_RejectsUnknownFields(t *testing.T) {
	srv := newTestServer(t, &fakeScanner{})
	resp := postScan(t, srv, `{"host":"example.com","weird":1}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status: got %d, want 400", resp.StatusCode)
	}
}

func TestScanPost_RejectsEmptyHost(t *testing.T) {
	srv := newTestServer(t, &fakeScanner{})
	resp := postScan(t, srv, `{"host":""}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status: got %d, want 400", resp.StatusCode)
	}
	if code := readErrorCode(t, resp); code != "invalid_host" {
		t.Errorf("code: got %s, want invalid_host", code)
	}
}

func TestScanPost_MapsTypedErrors(t *testing.T) {
	cases := []struct {
		name   string
		retErr error
		status int
		code   string
	}{
		{"invalid scheme", safehttp.ErrInvalidScheme, 400, "invalid_scheme"},
		{"ip literal", safehttp.ErrIPLiteral, 400, "ip_literal"},
		{"custom port blocked", safehttp.ErrCustomPortBlocked, 403, "custom_port_blocked"},
		{"private target blocked", safehttp.ErrPrivateTargetBlocked, 403, "private_target_blocked"},
		{"no allowed ip", safehttp.ErrNoAllowedIP, 502, "no_allowed_ip"},
		{"deadline", context.DeadlineExceeded, 408, "scan_timeout"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := &fakeScanner{runFunc: func(context.Context, scanner.Request) (*scan.Result, error) {
				return nil, c.retErr
			}}
			srv := newTestServer(t, fs)
			resp := postScan(t, srv, `{"host":"example.com"}`)
			if resp.StatusCode != c.status {
				t.Errorf("status: got %d, want %d", resp.StatusCode, c.status)
			}
			if code := readErrorCode(t, resp); code != c.code {
				t.Errorf("code: got %s, want %s", code, c.code)
			}
		})
	}
}

func TestScanPost_HappyPathReturnsBody(t *testing.T) {
	fs := &fakeScanner{runFunc: func(_ context.Context, req scanner.Request) (*scan.Result, error) {
		return &scan.Result{
			ID:     "abc",
			Host:   req.Host,
			Port:   443,
			Custom: []scan.CustomFinding{{ID: "custom.security_txt", Title: "security.txt", Status: scan.StatusPass}},
		}, nil
	}}
	srv := newTestServer(t, fs)
	resp := postScan(t, srv, `{"host":"example.com"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d, want 200", resp.StatusCode)
	}
	var got scan.Result
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.ID != "abc" || got.Host != "example.com" {
		t.Errorf("got %+v", got)
	}
}

func TestScanGet_NotFound(t *testing.T) {
	srv := newTestServer(t, &fakeScanner{store: map[string]*scan.Result{}})
	resp, _ := http.Get(srv.URL + "/api/v1/scan/missing")
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status: got %d, want 404", resp.StatusCode)
	}
	if code := readErrorCode(t, resp); code != "not_found" {
		t.Errorf("code: got %s, want not_found", code)
	}
}

func TestScanGet_HitReturnsCachedResult(t *testing.T) {
	want := &scan.Result{ID: "abc", Host: "example.com", Port: 443}
	srv := newTestServer(t, &fakeScanner{store: map[string]*scan.Result{"abc": want}})
	resp, _ := http.Get(srv.URL + "/api/v1/scan/abc")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d, want 200", resp.StatusCode)
	}
	var got scan.Result
	_ = json.NewDecoder(resp.Body).Decode(&got)
	if got.ID != "abc" {
		t.Errorf("got %+v", got)
	}
}

func TestChecks_ServesEmbeddedCatalog(t *testing.T) {
	srv := newTestServer(t, &fakeScanner{})
	resp, _ := http.Get(srv.URL + "/api/v1/checks")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d, want 200", resp.StatusCode)
	}
	var payload struct {
		Version string `json:"version"`
		Checks  []struct {
			ID string `json:"id"`
		} `json:"checks"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&payload)
	if payload.Version == "" {
		t.Error("version should be set")
	}
	if len(payload.Checks) == 0 {
		t.Error("checks list should be populated")
	}
}

func TestRouter_RejectsUnknownRoute(t *testing.T) {
	srv := newTestServer(t, &fakeScanner{})
	resp, _ := http.Get(srv.URL + "/api/v2/nope")
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status: got %d, want 404", resp.StatusCode)
	}
	if code := readErrorCode(t, resp); code != "not_found" {
		t.Errorf("code: got %s, want not_found", code)
	}
}

func TestRateLimit_TripsAfterBurst(t *testing.T) {
	// Tight per-IP limit so the test trips deterministically. The default
	// per-host limit (1/minute) would otherwise trip first because every
	// request targets the same host.
	cfg := config.Defaults()
	cfg.History.RateLimit.PerIP.Count = 2
	cfg.History.RateLimit.PerIP.Period = time.Hour
	cfg.History.RateLimit.PerHost.Count = 100
	cfg.History.RateLimit.PerHost.Period = time.Hour

	r := NewRouter(Deps{
		Scanner: &fakeScanner{},
		Config:  cfg,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	srv := httptest.NewServer(r)
	defer srv.Close()

	send := func() *http.Response {
		req, _ := http.NewRequest("POST", srv.URL+"/api/v1/scan", bytes.NewBufferString(`{"host":"example.com"}`))
		req.Header.Set("Content-Type", "application/json")
		resp, _ := http.DefaultClient.Do(req)
		return resp
	}
	for i := 0; i < 2; i++ {
		resp := send()
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("request %d should have passed, got 429", i)
		}
		_ = resp.Body.Close()
	}
	resp := send()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("3rd request: got %d, want 429", resp.StatusCode)
	}
	if code := readErrorCode(t, resp); code != "rate_limited" {
		t.Errorf("code: got %s, want rate_limited", code)
	}
}

func TestRouter_SetsSecurityHeaders(t *testing.T) {
	srv := newTestServer(t, &fakeScanner{})
	for _, path := range []string{"/api/v1/checks", "/api/v1/nope"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		for name, want := range map[string]string{
			"Content-Security-Policy":      "default-src 'none'; frame-ancestors 'none'",
			"X-Content-Type-Options":       "nosniff",
			"X-Frame-Options":              "DENY",
			"Referrer-Policy":              "strict-origin-when-cross-origin",
			"Cross-Origin-Opener-Policy":   "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin",
		} {
			if got := resp.Header.Get(name); got != want {
				t.Errorf("GET %s: %s = %q, want %q", path, name, got, want)
			}
		}
		if resp.Header.Get("Permissions-Policy") == "" {
			t.Errorf("GET %s: Permissions-Policy missing", path)
		}
		if resp.Header.Get("Strict-Transport-Security") != "" {
			t.Errorf("GET %s: HSTS belongs to the TLS-terminating proxy", path)
		}
	}
}

func TestScanPost_RejectsOversizedBody(t *testing.T) {
	srv := newTestServer(t, &fakeScanner{})
	resp := postScan(t, srv, `{"host":"`+strings.Repeat("a", 8<<10)+`.com"}`)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("status: got %d, want 413", resp.StatusCode)
	}
	if code := readErrorCode(t, resp); code != "body_too_large" {
		t.Errorf("code: got %s, want body_too_large", code)
	}
}

func TestScanPost_InvalidHostSkipsScannerAndHostBucket(t *testing.T) {
	called := false
	fs := &fakeScanner{runFunc: func(context.Context, scanner.Request) (*scan.Result, error) {
		called = true
		return &scan.Result{ID: "stub"}, nil
	}}
	srv := newTestServer(t, fs)
	resp := postScan(t, srv, `{"host":"not a host"}`)
	if code := readErrorCode(t, resp); code != "invalid_host" {
		t.Errorf("code: got %s, want invalid_host", code)
	}
	if called {
		t.Error("scanner must not run for an invalid host")
	}
}

func TestScanPost_HostBucketIsCanonical(t *testing.T) {
	srv := newTestServer(t, &fakeScanner{})
	first := postScan(t, srv, `{"host":"Example.COM"}`)
	_ = first.Body.Close()
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first: got %d, want 200", first.StatusCode)
	}
	// Default per-host limit is 1/minute: a case variant shares the bucket.
	resp := postScan(t, srv, `{"host":"https://example.com/"}`)
	if code := readErrorCode(t, resp); code != "rate_limited" {
		t.Errorf("code: got %s, want rate_limited", code)
	}
}

func TestClientIP_GroupsIPv6By64(t *testing.T) {
	cases := map[string]string{
		"203.0.113.7:1234":              "203.0.113.7",
		"[::ffff:203.0.113.7]:1234":     "203.0.113.7",
		"[2001:db8:1:2:aaaa::1]:443":    "2001:db8:1:2::/64",
		"[2001:db8:1:2:bbbb::9%en0]:80": "2001:db8:1:2::/64",
		"not-an-addr":                   "not-an-addr",
	}
	for in, want := range cases {
		r := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		r.RemoteAddr = in
		if got := clientIP(r); got != want {
			t.Errorf("clientIP(%q): got %q, want %q", in, got, want)
		}
	}
}

func TestRouter_APIResponsesAreNoIndex(t *testing.T) {
	srv := newTestServer(t, &fakeScanner{})
	for _, path := range []string{"/api/v1/checks", "/api/v1/nope"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got := resp.Header.Get("X-Robots-Tag"); got != "noindex" {
			t.Errorf("GET %s: X-Robots-Tag = %q, want noindex", path, got)
		}
	}
	resp, err := http.Get(srv.URL + "/apidocs")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("X-Robots-Tag"); got != "" {
		t.Errorf("GET /apidocs: X-Robots-Tag = %q, want none", got)
	}
}
