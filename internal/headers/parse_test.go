package headers

import (
	"strings"
	"testing"
)

func TestParseHSTS(t *testing.T) {
	cases := []struct {
		in   string
		want HSTSDirectives
	}{
		{"", HSTSDirectives{MaxAge: -1}},
		{"max-age=31536000", HSTSDirectives{MaxAge: 31536000}},
		{
			"max-age=63072000; includeSubDomains; preload",
			HSTSDirectives{MaxAge: 63072000, IncludeSubDomains: true, Preload: true},
		},
		{
			`max-age="31536000"; includeSubDomains`,
			HSTSDirectives{MaxAge: 31536000, IncludeSubDomains: true},
		},
		{"max-age=0", HSTSDirectives{MaxAge: 0}},
		{"includeSubDomains; preload", HSTSDirectives{MaxAge: -1, IncludeSubDomains: true, Preload: true}},
		{
			"MAX-AGE=31536000; INCLUDESUBDOMAINS",
			HSTSDirectives{MaxAge: 31536000, IncludeSubDomains: true},
		},
	}
	for _, c := range cases {
		got := ParseHSTS(c.in)
		if got != c.want {
			t.Errorf("ParseHSTS(%q) = %+v, want %+v", c.in, got, c.want)
		}
	}
}

func TestParseCSP(t *testing.T) {
	cases := []struct {
		in   string
		want CSPInfo
	}{
		{"default-src 'self'; script-src 'self' 'unsafe-inline'", CSPInfo{HasScriptSrc: true, HasDefaultSrc: true, ScriptUnsafeInline: true}},
		{"default-src 'self' 'unsafe-inline'", CSPInfo{HasDefaultSrc: true, DefaultUnsafeInline: true}},
		{"default-src 'self'; frame-ancestors 'none'", CSPInfo{HasDefaultSrc: true, HasFrameAncestors: true}},
		{"default-src 'self'; script-src 'self' https://cdn.example.com", CSPInfo{HasScriptSrc: true, HasDefaultSrc: true}},
		{"script-src 'nonce-abc' 'unsafe-inline'", CSPInfo{HasScriptSrc: true}},
		{"script-src 'unsafe-inline' 'sha256-abc='", CSPInfo{HasScriptSrc: true}},
		{"script-src 'unsafe-inline' 'strict-dynamic'", CSPInfo{HasScriptSrc: true}},
		{"default-src 'unsafe-inline' 'nonce-abc'", CSPInfo{HasDefaultSrc: true}},
		{"script-src 'self'; script-src 'unsafe-inline'", CSPInfo{HasScriptSrc: true}},
		{"Script-Src 'unsafe-inline'", CSPInfo{HasScriptSrc: true, ScriptUnsafeInline: true}},
		{"frame-ancestors 'self'", CSPInfo{HasFrameAncestors: true}},
		{" ; ;upgrade-insecure-requests;", CSPInfo{}},
		{"", CSPInfo{}},
	}
	for _, c := range cases {
		if got := ParseCSP(c.in); got != c.want {
			t.Errorf("ParseCSP(%q) = %+v, want %+v", c.in, got, c.want)
		}
	}
}

func TestCSPInfoScripts(t *testing.T) {
	cases := []struct {
		in               string
		restricts, allow bool
	}{
		{"frame-ancestors 'self'", false, false},
		{"script-src 'self'", true, false},
		{"default-src 'self'", true, false},
		{"default-src 'unsafe-inline'", true, true},
		{"default-src 'unsafe-inline'; script-src 'self'", true, false},
		{"default-src 'self'; script-src 'unsafe-inline'", true, true},
	}
	for _, c := range cases {
		p := ParseCSP(c.in)
		if p.RestrictsScripts() != c.restricts || p.AllowsAllInlineScripts() != c.allow {
			t.Errorf("%q: RestrictsScripts=%v AllowsAllInlineScripts=%v, want %v %v",
				c.in, p.RestrictsScripts(), p.AllowsAllInlineScripts(), c.restricts, c.allow)
		}
	}
}

func TestParseCookie(t *testing.T) {
	cases := []struct {
		in   string
		want CookieInfo
	}{
		{"session=abc", CookieInfo{Name: "session"}},
		{
			"session=abc; Path=/; Secure; HttpOnly; SameSite=Strict",
			CookieInfo{Name: "session", Secure: true, HTTPOnly: true, SameSite: "Strict"},
		},
		{
			"id=xyz; secure; samesite=lax",
			CookieInfo{Name: "id", Secure: true, SameSite: "lax"},
		},
	}
	for _, c := range cases {
		got := ParseCookie(c.in)
		if got != c.want {
			t.Errorf("ParseCookie(%q) = %+v, want %+v", c.in, got, c.want)
		}
	}
}

func TestServerLeaksVersion(t *testing.T) {
	cases := map[string]bool{
		"nginx/1.27.1":                          true,
		"Apache/2.4.52":                         true,
		"Apache/2.4.62 (Debian)":                true,
		"Apache/2":                              true, // ServerTokens Major
		"nginx/1":                               true,
		"Microsoft-IIS/10.0":                    true,
		"Microsoft-HTTPAPI/2.0":                 true,
		"openresty/1.21.4.1":                    true,
		"Werkzeug/3.0.1 Python/3.12.2":          true,
		"Jetty(9.4.z-SNAPSHOT)":                 true,
		"nginx 1.27":                            true,
		"Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f": true,
		"nginx":                                 false,
		"cloudflare":                            false,
		"AmazonS3":                              false,
		"envoy-lb7-prod":                        false,
		"BunnyCDN-FR1-1318":                     false,
		"Tengine/Aserver":                       false,
		"ECS (dcb/7F84)":                        false,
		"gws":                                   false,
		"Apache":                                false,
		"":                                      false,
	}
	for in, want := range cases {
		if got := ServerLeaksVersion(in); got != want {
			t.Errorf("ServerLeaksVersion(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestIsACAOWildcard(t *testing.T) {
	if !IsACAOWildcard("*") {
		t.Error("\"*\" should be wildcard")
	}
	if !IsACAOWildcard(" * ") {
		t.Error("\" * \" with surrounding spaces should be wildcard")
	}
	if IsACAOWildcard("https://example.com") {
		t.Error("non-wildcard misclassified")
	}
}

func TestParsePermissionsPolicy(t *testing.T) {
	got, ok := ParsePermissionsPolicy(`camera=(), microphone=(self "https://a.example" "https://b.example"), geolocation=self, fullscreen=*, usb=(self *), midi=none, camera=(self)`)
	if !ok {
		t.Fatal("valid policy should parse")
	}
	want := map[string]PermissionsAllowlist{
		"camera":      {Self: true}, // last definition wins
		"microphone":  {Self: true, Origins: []string{"https://a.example", "https://b.example"}},
		"geolocation": {Self: true},
		"fullscreen":  {All: true},
		"usb":         {All: true, Self: true},
		"midi":        {},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d features, want %d: %+v", len(got), len(want), got)
	}
	for f, w := range want {
		g := got[f]
		if g.All != w.All || g.Self != w.Self || strings.Join(g.Origins, " ") != strings.Join(w.Origins, " ") {
			t.Errorf("%s: got %+v, want %+v", f, g, w)
		}
	}
	if !got["midi"].Disabled() || got["camera"].Disabled() {
		t.Error("Disabled() should be true for midi=none only")
	}
}

// Dictionary grammar from RFC 9651 §3.2 and §4.2, including bare item types a
// permissions policy never uses: they must parse, not break the header.
func TestParseSFDictionary(t *testing.T) {
	valid := []string{
		"",
		"a",
		"a, b=?0",
		"a=1, b=-2, c=3.141, d=-0.5",
		`a="x \"quoted\" \\ y"`,
		"a=tok/en:x, b=*star",
		"a=:aGVsbG8=:",
		"a=@1659578233",
		`a=%"caf%c3%a9"`,
		"a=(1 2 tok);p=1;q, b=()",
		"a=( 1  2 )",
		"a=1;p, b=2\t,\tc=3",
		"  a=1  ",
		"a=999999999999999",
		"a=1.123",
	}
	for _, v := range valid {
		if _, ok := parseSFDictionary(v); !ok {
			t.Errorf("%q should parse", v)
		}
	}
	invalid := []string{
		"A=1",
		"1a=1",
		"a=1,",
		"a=1,,b=2",
		"a=1 b=2",
		"a =1",
		"a= 1",
		"a=1.",
		"a=1.1234",
		"a=1234567890123.1",
		"a=1234567890123456",
		`a="unterminated`,
		`a="bad \x escape"`,
		"a=(1",
		"a=(1)x",
		"a=(1,2)",
		"a=?2",
		"a=:not base64!:",
		"a=@1.5",
		`a=%"CAF%C3%A9"`,
		"a='self'",
		"a=1;P=2",
		"a=é",
	}
	for _, v := range invalid {
		if _, ok := parseSFDictionary(v); ok {
			t.Errorf("%q should not parse", v)
		}
	}
}
