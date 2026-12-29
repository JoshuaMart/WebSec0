package headers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"testing"

	"github.com/JoshuaMart/websec0/internal/safehttp"
	"github.com/JoshuaMart/websec0/internal/scan"
)

func makeTarget(t *testing.T, srv *httptest.Server) *safehttp.Target {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	tgt, err := safehttp.NewTarget("https", "example.test", port, netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	return tgt
}

func TestProbe_HappyPath(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "geolocation=()")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Add("Set-Cookie", "session=abc; Secure; HttpOnly; SameSite=Strict")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	report, _, err := Probe(context.Background(), makeTarget(t, srv), Options{FollowRedirects: true, MaxRedirects: 3})
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]scan.Status{
		"strict-transport-security": scan.StatusPass,
		"content-security-policy":   scan.StatusPass,
		"x-frame-options":           scan.StatusPass,
		"x-content-type-options":    scan.StatusPass,
		"referrer-policy":           scan.StatusPass,
		"permissions-policy":        scan.StatusPass,
	}
	for name, w := range want {
		if got := report.Core[name].Status; got != w {
			t.Errorf("%s: got %s, want %s", name, got, w)
		}
	}
	if report.Additional.CrossOriginOpenerPolicy == nil ||
		report.Additional.CrossOriginOpenerPolicy.Status != scan.StatusPass {
		t.Error("COOP same-origin should pass")
	}
	if len(report.Additional.SetCookie) != 1 || report.Additional.SetCookie[0].Status != scan.StatusPass {
		t.Errorf("session cookie should pass, got %+v", report.Additional.SetCookie)
	}
}

func TestProbe_EmptyResponse_AllCoreFail(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	report, _, err := Probe(context.Background(), makeTarget(t, srv), Options{FollowRedirects: true, MaxRedirects: 3})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range CoreHeaderNames {
		if report.Core[name].Status != scan.StatusFail {
			t.Errorf("%s: expected fail, got %s", name, report.Core[name].Status)
		}
	}
}

func TestFetch_CapturesMultipleSetCookie(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "a=1; Secure")
		w.Header().Add("Set-Cookie", "b=2; Secure")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	resp, err := Fetch(context.Background(), makeTarget(t, srv), Options{FollowRedirects: true, MaxRedirects: 3})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(resp.Header.Values("Set-Cookie")); got != 2 {
		t.Errorf("expected 2 Set-Cookie values, got %d", got)
	}
}

// An application and its proxy each adding X-Frame-Options is the common
// source of conflicting values; browsers then block every frame.
func TestProbe_ConflictingXFOLines_Warn(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("X-Frame-Options", "SAMEORIGIN")
		w.Header().Add("X-Frame-Options", "DENY")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	report, _, err := Probe(context.Background(), makeTarget(t, srv), Options{FollowRedirects: true, MaxRedirects: 3})
	if err != nil {
		t.Fatal(err)
	}
	got := report.Core["x-frame-options"]
	if got.Status != scan.StatusWarn || got.Value != "SAMEORIGIN, DENY" {
		t.Errorf("got status %s value %q, want warn with both values", got.Status, got.Value)
	}
}

// A proxy adding Referrer-Policy after the application's own: browsers apply
// the last line, so a weak upstream value followed by a strict one passes.
func TestProbe_ReferrerPolicyLastLineWins(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Referrer-Policy", "no-referrer-when-downgrade")
		w.Header().Add("Referrer-Policy", "strict-origin-when-cross-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	report, _, err := Probe(context.Background(), makeTarget(t, srv), Options{FollowRedirects: true, MaxRedirects: 3})
	if err != nil {
		t.Fatal(err)
	}
	got := report.Core["referrer-policy"]
	if got.Status != scan.StatusPass || got.Value != "no-referrer-when-downgrade, strict-origin-when-cross-origin" {
		t.Errorf("got status %s value %q, want pass with both values", got.Status, got.Value)
	}
}

// When safehttp.AllowRedirect rejects an off-host 3xx, Fetch should still
// surface the 3xx headers (HSTS, Server, …) and report the Location so the
// orchestrator can decide whether to retry on a sibling host.
func TestFetch_OffHostRedirect_ReturnsPartialHeaders(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		w.Header().Set("Location", "https://www.example.test/")
		w.WriteHeader(http.StatusMovedPermanently)
	}))
	defer srv.Close()

	resp, err := Fetch(context.Background(), makeTarget(t, srv), Options{FollowRedirects: true, MaxRedirects: 3})
	if err != nil {
		t.Fatalf("Fetch should swallow off-host rejection, got err=%v", err)
	}
	if resp.Redirect == nil || resp.Redirect.Location != "https://www.example.test/" {
		t.Errorf("redirect: got %+v, want https://www.example.test/", resp.Redirect)
	}
	if got := resp.Header.Get("Strict-Transport-Security"); got == "" {
		t.Errorf("HSTS from 3xx should be captured, got empty")
	}
}

func TestFetch_RedirectBudgets(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/second", http.StatusFound)
		case "/second":
			http.Redirect(w, r, "https://www.example.test/final", http.StatusFound)
		}
	}))
	defer srv.Close()
	for _, tc := range []struct {
		name         string
		opts         Options
		wantRedirect bool
		remaining    int
		wantErr      bool
	}{
		{"disabled", Options{false, 3}, false, 0, false},
		{"zero", Options{true, 0}, false, 0, false},
		{"one", Options{true, 1}, false, 0, true},
		{"exactly two", Options{true, 2}, true, 0, false},
		{"three", Options{true, 3}, true, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := Fetch(context.Background(), makeTarget(t, srv), tc.opts)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v", err)
			}
			if err != nil {
				return
			}
			redirect := resp.Redirect
			if (redirect != nil) != tc.wantRedirect {
				t.Fatalf("redirect=%+v", redirect)
			}
			if redirect != nil && redirect.Remaining != tc.remaining {
				t.Fatalf("remaining=%d", redirect.Remaining)
			}
		})
	}
}

func TestProbe_RecordsGradedResponse(t *testing.T) {
	follow := Options{FollowRedirects: true, MaxRedirects: 3}
	for _, tc := range []struct {
		name        string
		status      int
		location    string
		opts        Options
		wantStatus  int
		wantOffHost bool
	}{
		{"200", http.StatusOK, "", follow, http.StatusOK, false},
		{"403", http.StatusForbidden, "", follow, http.StatusForbidden, false},
		{"same-host redirect", http.StatusFound, "/final", follow, http.StatusTeapot, false},
		{"same-host redirect not followed", http.StatusFound, "/final", Options{}, http.StatusFound, false},
		{"off-host redirect", http.StatusMovedPermanently, "https://other.test/", follow, http.StatusMovedPermanently, true},
		{"off-host redirect not followed", http.StatusFound, "https://other.test/", Options{}, http.StatusFound, true},
		{"redirect without location", http.StatusFound, "", follow, http.StatusFound, false},
		{"location on a 200", http.StatusOK, "https://other.test/", follow, http.StatusOK, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/final" {
					w.WriteHeader(http.StatusTeapot)
					return
				}
				if tc.location != "" {
					w.Header().Set("Location", tc.location)
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()

			report, _, err := Probe(context.Background(), makeTarget(t, srv), tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if report.StatusCode != tc.wantStatus || report.OffHostRedirect != tc.wantOffHost {
				t.Errorf("got status %d off-host %v, want %d %v",
					report.StatusCode, report.OffHostRedirect, tc.wantStatus, tc.wantOffHost)
			}
		})
	}
}
