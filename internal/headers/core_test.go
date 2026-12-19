package headers

import (
	"net/http"
	"testing"

	"github.com/JoshuaMart/websec0/internal/scan"
)

func TestEvalHSTS(t *testing.T) {
	cases := []struct {
		name   string
		v      string
		status scan.Status
	}{
		{"absent", "", scan.StatusFail},
		{"too short", "max-age=86400", scan.StatusWarn},
		{"long enough, no includeSubDomains", "max-age=31536000", scan.StatusWarn},
		{"strong", "max-age=63072000; includeSubDomains; preload", scan.StatusPass},
	}
	for _, c := range cases {
		got := evalHSTS(c.v)
		if got.Status != c.status {
			t.Errorf("%s: got %s, want %s", c.name, got.Status, c.status)
		}
	}
}

// Cases follow CSP Level 3: §6.7.3.2 for 'unsafe-inline' next to a nonce,
// hash or 'strict-dynamic', §2.2.1 for duplicate directives, and §2.2.2 for
// several policies in one response, each of which browsers enforce.
func TestEvalCSP(t *testing.T) {
	cases := []struct {
		name   string
		lines  []string
		status scan.Status
		value  string
	}{
		{"absent", nil, scan.StatusFail, ""},
		{"blank header is absent", []string{" "}, scan.StatusFail, ""},
		{"safe", []string{"default-src 'self'; script-src 'self'"}, scan.StatusPass, "default-src 'self'; script-src 'self'"},
		{"default-src only", []string{"default-src 'self'"}, scan.StatusPass, "default-src 'self'"},
		{"unsafe-inline in style-src only", []string{"style-src 'unsafe-inline'; script-src 'self'"}, scan.StatusPass, "style-src 'unsafe-inline'; script-src 'self'"},

		// A policy with no script rule does nothing against XSS.
		{"frame-ancestors alone", []string{"frame-ancestors 'self'"}, scan.StatusWarn, "frame-ancestors 'self'"},
		{"upgrade-insecure-requests alone", []string{"upgrade-insecure-requests"}, scan.StatusWarn, "upgrade-insecure-requests"},
		{"no script-src or default-src", []string{"object-src 'none'; base-uri 'self'; img-src *"}, scan.StatusWarn, "object-src 'none'; base-uri 'self'; img-src *"},
		{"report-only directives alone", []string{"report-uri /csp; report-to csp"}, scan.StatusWarn, "report-uri /csp; report-to csp"},

		// 'unsafe-inline' allows every inline script.
		{"unsafe-inline script", []string{"script-src 'self' 'unsafe-inline'"}, scan.StatusWarn, "script-src 'self' 'unsafe-inline'"},
		{"unsafe-inline default fallback", []string{"default-src 'self' 'unsafe-inline'"}, scan.StatusWarn, "default-src 'self' 'unsafe-inline'"},
		{"unsafe-inline in any case", []string{"script-src 'self' 'UNSAFE-INLINE'"}, scan.StatusWarn, "script-src 'self' 'UNSAFE-INLINE'"},
		{"script-src overrides a safe default-src", []string{"default-src 'self'; script-src 'unsafe-inline'"}, scan.StatusWarn, "default-src 'self'; script-src 'unsafe-inline'"},
		{"nonce in default-src does not cover script-src", []string{"default-src 'nonce-abc123'; script-src 'unsafe-inline'"}, scan.StatusWarn, "default-src 'nonce-abc123'; script-src 'unsafe-inline'"},
		{"empty nonce is not a nonce-source", []string{"script-src 'unsafe-inline' 'nonce-'"}, scan.StatusWarn, "script-src 'unsafe-inline' 'nonce-'"},
		{"unknown hash algorithm is not a hash-source", []string{"script-src 'unsafe-inline' 'sha1-abc='"}, scan.StatusWarn, "script-src 'unsafe-inline' 'sha1-abc='"},

		// Browsers ignore 'unsafe-inline' next to a nonce, a hash or 'strict-dynamic'.
		{"unsafe-inline with nonce", []string{"script-src 'nonce-r4nd0m' 'unsafe-inline'"}, scan.StatusPass, "script-src 'nonce-r4nd0m' 'unsafe-inline'"},
		{"unsafe-inline with sha256", []string{"script-src 'self' 'unsafe-inline' 'sha256-B2yPHKaXnvFWtRChIbabYmUBFZdVfKKXHbWtWidDVF8='"}, scan.StatusPass, "script-src 'self' 'unsafe-inline' 'sha256-B2yPHKaXnvFWtRChIbabYmUBFZdVfKKXHbWtWidDVF8='"},
		{"unsafe-inline with sha384", []string{"script-src 'unsafe-inline' 'sha384-abc+/def'"}, scan.StatusPass, "script-src 'unsafe-inline' 'sha384-abc+/def'"},
		{"unsafe-inline with sha512", []string{"script-src 'unsafe-inline' 'sha512-abc_-def=='"}, scan.StatusPass, "script-src 'unsafe-inline' 'sha512-abc_-def=='"},
		{"unsafe-inline with strict-dynamic", []string{"script-src 'unsafe-inline' 'strict-dynamic' https:"}, scan.StatusPass, "script-src 'unsafe-inline' 'strict-dynamic' https:"},
		{"nonce in any case", []string{"script-src 'unsafe-inline' 'NONCE-abc'"}, scan.StatusPass, "script-src 'unsafe-inline' 'NONCE-abc'"},
		{"strict CSP with object-src and base-uri", []string{"script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'"}, scan.StatusPass, "script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'"},
		{"unsafe-inline with nonce in default-src fallback", []string{"default-src 'self' 'unsafe-inline' 'nonce-abc'"}, scan.StatusPass, "default-src 'self' 'unsafe-inline' 'nonce-abc'"},

		// The first of two identical directives wins.
		{"duplicate script-src keeps the first", []string{"script-src 'self'; script-src 'unsafe-inline'"}, scan.StatusPass, "script-src 'self'; script-src 'unsafe-inline'"},
		{"duplicate script-src in another case keeps the first", []string{"script-src 'unsafe-inline'; SCRIPT-SRC 'self'"}, scan.StatusWarn, "script-src 'unsafe-inline'; SCRIPT-SRC 'self'"},

		// Every policy is enforced: one that restricts scripts is enough.
		{"script rule in a second line", []string{"frame-ancestors 'self'", "script-src 'self'"}, scan.StatusPass, "frame-ancestors 'self', script-src 'self'"},
		{"script rule in a second comma-separated policy", []string{"frame-ancestors 'self', default-src 'self'"}, scan.StatusPass, "frame-ancestors 'self', default-src 'self'"},
		{"unsafe-inline in one line, nonce policy in another", []string{"script-src 'unsafe-inline'", "script-src 'nonce-abc'"}, scan.StatusPass, "script-src 'unsafe-inline', script-src 'nonce-abc'"},
		{"no line restricts scripts", []string{"frame-ancestors 'none'", "upgrade-insecure-requests"}, scan.StatusWarn, "frame-ancestors 'none', upgrade-insecure-requests"},
		{"every line allows inline scripts", []string{"script-src 'unsafe-inline'", "default-src * 'unsafe-inline'"}, scan.StatusWarn, "script-src 'unsafe-inline', default-src * 'unsafe-inline'"},
	}
	for _, c := range cases {
		h := http.Header{}
		for _, v := range c.lines {
			h.Add("Content-Security-Policy", v)
		}
		got := evalCSP(h)
		if got.Status != c.status {
			t.Errorf("%s: got %s, want %s", c.name, got.Status, c.status)
		}
		if got.Value != c.value || got.Present != (c.value != "") {
			t.Errorf("%s: got present=%v value=%q, want value %q", c.name, got.Present, got.Value, c.value)
		}
	}
}

// A CSP with only frame-ancestors still covers X-Frame-Options, but earns
// half the CSP weight because it does not restrict scripts.
func TestEvaluateCore_FrameAncestorsOnlyCSP(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Security-Policy", "frame-ancestors 'self'")
	core := EvaluateCore(h)
	if got := core["content-security-policy"].Status; got != scan.StatusWarn {
		t.Errorf("CSP: got %s, want warn", got)
	}
	if got := core["x-frame-options"].Status; got != scan.StatusPass {
		t.Errorf("XFO: got %s, want pass", got)
	}
}

// Report-only policies are not enforced and are not graded.
func TestEvalCSP_ReportOnlyIgnored(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Security-Policy-Report-Only", "script-src 'self'")
	if got := evalCSP(h); got.Status != scan.StatusFail || got.Present {
		t.Errorf("got %+v, want an absent fail", got)
	}
}

// Cases follow the value tables of the HTML Standard's X-Frame-Options
// section: a value combined into one line and the same values sent as
// separate lines must grade the same.
func TestEvalXFO(t *testing.T) {
	cases := []struct {
		name   string
		xfo    []string
		csp    []string
		status scan.Status
		value  string
	}{
		{"absent, no CSP", nil, nil, scan.StatusFail, ""},
		{"DENY", []string{"DENY"}, nil, scan.StatusPass, "DENY"},
		{"SAMEORIGIN lowercase, padded", []string{" sameorigin "}, nil, scan.StatusPass, " sameorigin "},
		{"same value twice in two lines", []string{"DENY", "deny"}, nil, scan.StatusPass, "DENY, deny"},
		{"same value twice in one line", []string{"SAMEORIGIN, SAMEORIGIN"}, nil, scan.StatusPass, "SAMEORIGIN, SAMEORIGIN"},
		{"conflict in two lines", []string{"SAMEORIGIN", "DENY"}, nil, scan.StatusWarn, "SAMEORIGIN, DENY"},
		{"conflict in one line", []string{"DENY, SAMEORIGIN"}, nil, scan.StatusWarn, "DENY, SAMEORIGIN"},
		{"trailing comma", []string{"SAMEORIGIN,"}, nil, scan.StatusWarn, "SAMEORIGIN,"},
		{"ALLOWALL with an invalid value", []string{"ALLOWALL, INVALID"}, nil, scan.StatusWarn, "ALLOWALL, INVALID"},
		{"lone ALLOWALL is ignored", []string{"ALLOWALL"}, nil, scan.StatusFail, "ALLOWALL"},
		{"lone ALLOW-FROM is ignored", []string{"ALLOW-FROM https://example.com/"}, nil, scan.StatusFail, "ALLOW-FROM https://example.com/"},
		{"two invalid values are ignored", []string{"INVALID", "OTHER"}, nil, scan.StatusFail, "INVALID, OTHER"},
		{"blank header is absent", []string{" "}, nil, scan.StatusFail, ""},
		{"absent but CSP frame-ancestors", nil, []string{"frame-ancestors 'none'"}, scan.StatusPass, ""},
		{"absent and CSP without frame-ancestors", nil, []string{"default-src 'self'"}, scan.StatusFail, ""},
		{"ALLOW-FROM overridden by frame-ancestors", []string{"ALLOW-FROM https://example.com/"}, []string{"frame-ancestors https://example.com"}, scan.StatusPass, "ALLOW-FROM https://example.com/"},
		{"conflict overridden by frame-ancestors", []string{"SAMEORIGIN", "DENY"}, []string{"frame-ancestors 'self'"}, scan.StatusPass, "SAMEORIGIN, DENY"},
		{"frame-ancestors in a second CSP line", nil, []string{"default-src 'self'", "frame-ancestors 'none'"}, scan.StatusPass, ""},
		{"frame-ancestors in a second comma-separated policy", nil, []string{"default-src 'self', frame-ancestors 'none'"}, scan.StatusPass, ""},
	}
	for _, c := range cases {
		h := http.Header{}
		for _, v := range c.xfo {
			h.Add("X-Frame-Options", v)
		}
		for _, v := range c.csp {
			h.Add("Content-Security-Policy", v)
		}
		got := evalXFO(h)
		if got.Status != c.status {
			t.Errorf("%s: got %s, want %s", c.name, got.Status, c.status)
		}
		if got.Value != c.value || got.Present != (c.value != "") {
			t.Errorf("%s: got present=%v value=%q, want value %q", c.name, got.Present, got.Value, c.value)
		}
	}
}

// Cases follow what Chrome 152 applied to a script served as text/plain:
// only the first value of the header counts.
func TestEvalXCTO(t *testing.T) {
	cases := []struct {
		name   string
		lines  []string
		status scan.Status
	}{
		{"absent", nil, scan.StatusFail},
		{"blank header is absent", []string{" "}, scan.StatusFail},
		{"nosniff", []string{"nosniff"}, scan.StatusPass},
		{"any case", []string{"NoSniff"}, scan.StatusPass},
		{"nosniff first in a list", []string{"nosniff, foo"}, scan.StatusPass},
		{"nosniff twice in one line", []string{"nosniff, nosniff"}, scan.StatusPass},
		{"nosniff twice in two lines", []string{"nosniff", "nosniff"}, scan.StatusPass},
		{"nosniff second in a list", []string{"foo, nosniff"}, scan.StatusFail},
		{"nosniff in a second line", []string{"foo", "nosniff"}, scan.StatusFail},
		{"quoted value", []string{`"nosniff"`}, scan.StatusFail},
		{"other value", []string{"garbage"}, scan.StatusFail},
	}
	for _, c := range cases {
		h := http.Header{}
		for _, v := range c.lines {
			h.Add("X-Content-Type-Options", v)
		}
		got := evalXCTO(h)
		if got.Status != c.status {
			t.Errorf("%s: got %s, want %s", c.name, got.Status, c.status)
		}
		if wantPresent := len(c.lines) > 0 && c.lines[0] != " "; got.Present != wantPresent {
			t.Errorf("%s: got present=%v, want %v", c.name, got.Present, wantPresent)
		}
	}
}

// Browsers apply the last recognised value, whether values come as separate
// header lines or as a comma-separated list, and skip unknown ones.
func TestEvalReferrerPolicy(t *testing.T) {
	cases := []struct {
		name   string
		lines  []string
		status scan.Status
		value  string
	}{
		{"absent", nil, scan.StatusFail, ""},
		{"blank header is absent", []string{" "}, scan.StatusFail, ""},
		{"strict policy", []string{"strict-origin-when-cross-origin"}, scan.StatusPass, "strict-origin-when-cross-origin"},
		{"no-referrer-when-downgrade", []string{"no-referrer-when-downgrade"}, scan.StatusWarn, "no-referrer-when-downgrade"},
		{"unsafe-url in any case", []string{"Unsafe-URL"}, scan.StatusWarn, "Unsafe-URL"},
		{"origin passes", []string{"origin"}, scan.StatusPass, "origin"},
		{"fallback list, strict last", []string{"no-referrer, strict-origin-when-cross-origin"}, scan.StatusPass, "no-referrer, strict-origin-when-cross-origin"},
		{"list with unsafe-url last", []string{"no-referrer, unsafe-url"}, scan.StatusWarn, "no-referrer, unsafe-url"},
		{"two lines, unsafe-url last", []string{"strict-origin-when-cross-origin", "unsafe-url"}, scan.StatusWarn, "strict-origin-when-cross-origin, unsafe-url"},
		{"two lines, strict last", []string{"no-referrer-when-downgrade", "strict-origin-when-cross-origin"}, scan.StatusPass, "no-referrer-when-downgrade, strict-origin-when-cross-origin"},
		{"unknown value last is skipped", []string{"unsafe-url, made-up-policy"}, scan.StatusWarn, "unsafe-url, made-up-policy"},
		{"trailing comma is skipped", []string{"unsafe-url,"}, scan.StatusWarn, "unsafe-url,"},
		{"unknown value alone", []string{"made-up-policy"}, scan.StatusFail, "made-up-policy"},
		{"quoted value is unknown", []string{`"no-referrer"`}, scan.StatusFail, `"no-referrer"`},
	}
	for _, c := range cases {
		h := http.Header{}
		for _, v := range c.lines {
			h.Add("Referrer-Policy", v)
		}
		got := evalReferrerPolicy(h)
		if got.Status != c.status {
			t.Errorf("%s: got %s, want %s", c.name, got.Status, c.status)
		}
		if got.Value != c.value || got.Present != (c.value != "") {
			t.Errorf("%s: got present=%v value=%q, want value %q", c.name, got.Present, got.Value, c.value)
		}
	}
}

// Statuses follow what Chrome 152 applied for each header: a syntax error
// drops the whole header, and the last definition of a feature wins.
func TestEvalPermissionsPolicy(t *testing.T) {
	cases := []struct {
		name   string
		lines  []string
		status scan.Status
	}{
		{"absent", nil, scan.StatusFail},
		{"blank header is absent", []string{" "}, scan.StatusFail},
		{"sensitive features disabled", []string{"camera=(), microphone=(), geolocation=()"}, scan.StatusPass},
		{"one sensitive feature disabled", []string{"geolocation=()"}, scan.StatusPass},
		{"camera kept for self, usb disabled", []string{"camera=(self), microphone=(self), usb=()"}, scan.StatusPass},
		{"delegated to one origin", []string{`camera=(self "https://meet.example"), microphone=(self "https://meet.example"), geolocation=()`}, scan.StatusPass},
		{"with parameters", []string{"camera=();report-to=main, microphone=()"}, scan.StatusPass},
		{"none token disables", []string{"camera=none"}, scan.StatusPass},
		{"upper-case name drops the header", []string{"Camera=(), microphone=()"}, scan.StatusFail},
		{"spaces around = drop the header", []string{"camera = (), microphone=()"}, scan.StatusFail},
		{"quoted self drops the header", []string{"camera=('self'), microphone=()"}, scan.StatusFail},
		{"trailing comma drops the header", []string{"camera=(), microphone=(),"}, scan.StatusFail},
		{"Feature-Policy syntax drops the header", []string{"camera 'none'; microphone 'none'"}, scan.StatusFail},
		{"bare origin is ignored, nothing disabled", []string{"camera=(self https://video.example)"}, scan.StatusWarn},
		{"no sensitive feature", []string{"fullscreen=(self)"}, scan.StatusWarn},
		{"obsolete feature only", []string{"interest-cohort=()"}, scan.StatusWarn},
		{"sensitive feature open to all", []string{"camera=*, microphone=()"}, scan.StatusWarn},
		{"star inside a list", []string{"camera=(self *), microphone=()"}, scan.StatusWarn},
		{"second line reopens the feature", []string{"camera=()", "camera=*"}, scan.StatusWarn},
		{"second line disables", []string{"geolocation=(self), interest-cohort=()", "camera=(), microphone=(), geolocation=()"}, scan.StatusPass},
	}
	for _, c := range cases {
		h := http.Header{}
		for _, v := range c.lines {
			h.Add("Permissions-Policy", v)
		}
		got := evalPermissionsPolicy(h)
		if got.Status != c.status {
			t.Errorf("%s: got %s, want %s", c.name, got.Status, c.status)
		}
		if wantPresent := c.status != scan.StatusFail || (len(c.lines) > 0 && c.lines[0] != " "); got.Present != wantPresent {
			t.Errorf("%s: got present=%v, want %v", c.name, got.Present, wantPresent)
		}
	}
}

func TestEvaluateCore_ReturnsAllSixKeys(t *testing.T) {
	core := EvaluateCore(http.Header{})
	for _, name := range CoreHeaderNames {
		if _, ok := core[name]; !ok {
			t.Errorf("missing key %q in core map", name)
		}
	}
}
