package headers

import (
	"net/http"
	"strings"

	"github.com/JoshuaMart/websec0/internal/scan"
)

// MinHSTSMaxAge is the threshold below which HSTS is considered weak (in seconds).
const MinHSTSMaxAge = 31536000 // one year

// CoreHeaderNames lists the six score-contributing headers in stable order
var CoreHeaderNames = []string{
	"strict-transport-security",
	"content-security-policy",
	"x-frame-options",
	"x-content-type-options",
	"referrer-policy",
	"permissions-policy",
}

// EvaluateCore returns one HeaderResult per core header. Map keys match
// (lowercase header names).
func EvaluateCore(h http.Header) map[string]scan.HeaderResult {
	return map[string]scan.HeaderResult{
		"strict-transport-security": evalHSTS(h.Get("Strict-Transport-Security")),
		"content-security-policy":   evalCSP(h),
		"x-frame-options":           evalXFO(h),
		"x-content-type-options":    evalXCTO(h),
		"referrer-policy":           evalReferrerPolicy(h),
		"permissions-policy":        evalPermissionsPolicy(h),
	}
}

func evalHSTS(v string) scan.HeaderResult {
	if v == "" {
		return scan.HeaderResult{Present: false, Status: scan.StatusFail}
	}
	p := ParseHSTS(v)
	if p.MaxAge < MinHSTSMaxAge {
		return scan.HeaderResult{Present: true, Value: v, Status: scan.StatusWarn}
	}
	if !p.IncludeSubDomains {
		return scan.HeaderResult{Present: true, Value: v, Status: scan.StatusWarn}
	}
	return scan.HeaderResult{Present: true, Value: v, Status: scan.StatusPass}
}

// evalCSP grades the enforced Content-Security-Policy: every header line
// and every comma-separated policy in a line, as browsers enforce them all
// and a script must pass each one. It passes when at least one policy
// restricts scripts (script-src, or default-src as its fallback) without
// allowing every inline script. 'unsafe-inline' next to a nonce, a hash or
// 'strict-dynamic' does not allow them, as browsers ignore it (CSP Level 3
// §6.7.3.2). Any other policy warns: one that allows all inline scripts, or
// one with no script rule at all, such as frame-ancestors or
// upgrade-insecure-requests alone, which browsers apply but which does
// nothing against cross-site scripting.
func evalCSP(h http.Header) scan.HeaderResult {
	lines := h.Values("Content-Security-Policy")
	raw := strings.Join(lines, ", ")
	if strings.TrimSpace(raw) == "" {
		return scan.HeaderResult{Present: false, Status: scan.StatusFail}
	}
	res := scan.HeaderResult{Present: true, Value: raw, Status: scan.StatusWarn}
	for _, line := range lines {
		for _, policy := range strings.Split(line, ",") {
			if p := ParseCSP(policy); p.RestrictsScripts() && !p.AllowsAllInlineScripts() {
				res.Status = scan.StatusPass
				return res
			}
		}
	}
	return res
}

// evalXFO follows the HTML Standard's X-Frame-Options processing model. An
// enforced CSP with frame-ancestors makes browsers ignore XFO entirely, so it
// passes whatever XFO says. Otherwise every XFO value, across header lines and
// comma-separated lists, is collected: a lone DENY or SAMEORIGIN passes;
// conflicting values make browsers block framing everywhere, which protects
// but breaks same-origin frames (warn); a lone invalid value such as
// ALLOW-FROM is ignored by browsers and fails like a missing header.
func evalXFO(h http.Header) scan.HeaderResult {
	raw := strings.Join(h.Values("X-Frame-Options"), ", ")
	present := strings.TrimSpace(raw) != ""
	res := scan.HeaderResult{Present: present, Status: scan.StatusFail}
	if present {
		res.Value = raw
	}
	if hasFrameAncestors(h) {
		res.Status = scan.StatusPass
		return res
	}
	if !present {
		return res
	}
	values := map[string]bool{}
	for _, v := range strings.Split(raw, ",") {
		values[strings.ToLower(strings.Trim(v, " \t"))] = true
	}
	if len(values) > 1 {
		if values["deny"] || values["sameorigin"] || values["allowall"] {
			res.Status = scan.StatusWarn
		}
		return res
	}
	if values["deny"] || values["sameorigin"] {
		res.Status = scan.StatusPass
	}
	return res
}

// hasFrameAncestors reports whether any Content-Security-Policy in the
// response sets frame-ancestors. Browsers enforce every policy, whether sent
// as separate header lines or as a comma-separated list in one line.
func hasFrameAncestors(h http.Header) bool {
	for _, line := range h.Values("Content-Security-Policy") {
		for _, policy := range strings.Split(line, ",") {
			if ParseCSP(policy).HasFrameAncestors {
				return true
			}
		}
	}
	return false
}

// evalXCTO follows the Fetch standard's "determine nosniff": browsers split
// every X-Content-Type-Options line on commas and apply nosniff only when the
// first value is nosniff, in any case. Any other first value is ignored by
// browsers, so it fails like a missing header.
func evalXCTO(h http.Header) scan.HeaderResult {
	raw := strings.Join(h.Values("X-Content-Type-Options"), ", ")
	if strings.TrimSpace(raw) == "" {
		return scan.HeaderResult{Present: false, Status: scan.StatusFail}
	}
	res := scan.HeaderResult{Present: true, Value: raw, Status: scan.StatusFail}
	first, _, _ := strings.Cut(raw, ",")
	if strings.EqualFold(strings.Trim(first, " \t"), "nosniff") {
		res.Status = scan.StatusPass
	}
	return res
}

// referrerPolicies lists the values defined by the Referrer Policy spec.
var referrerPolicies = map[string]bool{
	"no-referrer":                     true,
	"no-referrer-when-downgrade":      true,
	"same-origin":                     true,
	"origin":                          true,
	"strict-origin":                   true,
	"origin-when-cross-origin":        true,
	"strict-origin-when-cross-origin": true,
	"unsafe-url":                      true,
}

// permissiveReferrer lists Referrer-Policy values that leak too much.
var permissiveReferrer = map[string]bool{
	"unsafe-url":                 true,
	"no-referrer-when-downgrade": true,
}

// evalReferrerPolicy grades the policy browsers apply: the last recognised
// value across all header lines and comma-separated lists (Referrer Policy
// §8.1). Unknown values are skipped, as browsers do; a header with no
// recognised value leaves the browser default in place and fails like a
// missing one.
func evalReferrerPolicy(h http.Header) scan.HeaderResult {
	raw := strings.Join(h.Values("Referrer-Policy"), ", ")
	if strings.TrimSpace(raw) == "" {
		return scan.HeaderResult{Present: false, Status: scan.StatusFail}
	}
	policy := ""
	for _, v := range strings.Split(raw, ",") {
		if v = strings.ToLower(strings.Trim(v, " \t")); referrerPolicies[v] {
			policy = v
		}
	}
	res := scan.HeaderResult{Present: true, Value: raw, Status: scan.StatusPass}
	switch {
	case policy == "":
		res.Status = scan.StatusFail
	case permissiveReferrer[policy]:
		res.Status = scan.StatusWarn
	}
	return res
}

// sensitiveFeatures are the Permissions-Policy features behind a permission
// prompt or hardware access. Their default allowlist is already self, so only
// disabling one with () protects against scripts running in the page itself.
var sensitiveFeatures = []string{
	"camera", "microphone", "geolocation", "payment", "usb",
	"serial", "hid", "bluetooth", "midi", "display-capture",
}

// evalPermissionsPolicy grades the policy browsers apply. A value that does
// not parse as a Structured Field dictionary is ignored by browsers and fails
// like a missing header. A valid policy passes when it disables at least one
// sensitive feature and opens none of them to every origin with *; otherwise
// it warns.
func evalPermissionsPolicy(h http.Header) scan.HeaderResult {
	raw := strings.Join(h.Values("Permissions-Policy"), ", ")
	if strings.TrimSpace(raw) == "" {
		return scan.HeaderResult{Present: false, Status: scan.StatusFail}
	}
	res := scan.HeaderResult{Present: true, Value: raw, Status: scan.StatusFail}
	policy, ok := ParsePermissionsPolicy(raw)
	if !ok {
		return res
	}
	disabled, openToAll := false, false
	for _, f := range sensitiveFeatures {
		a, set := policy[f]
		switch {
		case !set:
		case a.All:
			openToAll = true
		case a.Disabled():
			disabled = true
		}
	}
	res.Status = scan.StatusWarn
	if disabled && !openToAll {
		res.Status = scan.StatusPass
	}
	return res
}
