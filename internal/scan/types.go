// Package scan defines the public payload shapes returned by the scanner
// API. These types are intended for JSON marshalling — the field names
// are normative and consumed by both the frontend and downstream agents.
package scan

import (
	"encoding/json"
	"time"
)

// Status is a per-finding outcome label used in header and custom checks.
type Status string

// Status values.
const (
	StatusPass Status = "pass"
	StatusFail Status = "fail"
	StatusWarn Status = "warn"
	StatusInfo Status = "info"
)

// Severity is the colour-band attached to TLS cipher rows and vulnerability
// findings.
type Severity string

// Severity values.
const (
	SeverityGood Severity = "good"
	SeverityWarn Severity = "warn"
	SeverityBad  Severity = "bad"
	SeverityInfo Severity = "info"
)

// Probe identifies how a TLS protocol's "offered" flag was measured.
type Probe string

// Probe values.
const (
	ProbeStdlib         Probe = "stdlib"
	ProbeRawClientHello Probe = "raw_clienthello"
	// ProbeAborted marks a protocol row whose handshake was never attempted
	// because the scanner detected a mid-scan ban from the target and
	// stopped probing legacy versions to preserve what was already
	// observed. Offered is always false on aborted rows; the absence of
	// data is itself the signal — distinct from a measured "not offered".
	ProbeAborted Probe = "aborted"
)

// TLSScanStatus describes whether the TLS probe ran to completion.
type TLSScanStatus string

// TLSScanStatus values.
const (
	TLSScanStatusUnknown        TLSScanStatus = ""
	TLSScanStatusComplete       TLSScanStatus = "complete"
	TLSScanStatusPartialBlocked TLSScanStatus = "partial_blocked"
)

// Result is the top-level scan response.
type Result struct {
	ID         string          `json:"id"`
	Host       string          `json:"host"`
	Port       int             `json:"port"`
	ResolvedIP string          `json:"resolved_ip"`
	ScannedAt  time.Time       `json:"scanned_at"`
	DurationMs int64           `json:"duration_ms"`
	TLS        *TLSReport      `json:"tls,omitempty"`
	Headers    *HeadersReport  `json:"headers,omitempty"`
	Custom     []CustomFinding `json:"custom,omitempty"`
	Email      *EmailReport    `json:"email,omitempty"`
}

// TLSReport carries the full TLS observation: the four sub-scores and
// final grade, the offered protocol matrix, the cipher list, the chain
// trust outcome (ChainTrust), OCSP stapling state, the negotiated
// CipherPreference (server vs client), session-resumption support, and
// the derived vulnerability findings.
type TLSReport struct {
	Grade            Grade             `json:"grade"`
	Scores           TLSScores         `json:"scores"`
	Protocols        []ProtocolSupport `json:"protocols"`
	Ciphers          []Cipher          `json:"ciphers"`
	CipherPreference CipherPreference  `json:"cipher_preference,omitempty"`
	CertificateChain []Certificate     `json:"certificate_chain"`
	ChainTrust       ChainTrust        `json:"chain_trust"`
	// P256CAs names the CA certificates with an ECDSA P-256 key on the
	// chain. Browsers distrust such chains from 15 March 2027. Empty when
	// the chain has none; nil when no chain was captured.
	P256CAs           []string          `json:"p256_cas"`
	OCSPStapling      bool              `json:"ocsp_stapling"`
	OCSPStatus        OCSPStatus        `json:"ocsp_status,omitempty"`
	OCSPResponder     *bool             `json:"ocsp_responder,omitempty"` // Leaf lists an OCSP URL (AIA id-ad-ocsp); nil when no leaf was captured.
	HandshakeSCTs     *SCTSummary       `json:"handshake_scts,omitempty"`
	CertificateSCTs   *CertificateSCTs  `json:"certificate_scts,omitempty"`
	SessionResumption SessionResumption `json:"session_resumption,omitempty"`
	// PostQuantumKX reports whether a TLS 1.3 handshake offering only the
	// hybrid X25519MLKEM768 group succeeds. Informational only.
	PostQuantumKX   PostQuantumKX          `json:"post_quantum_kx,omitempty"`
	Vulnerabilities []VulnerabilityFinding `json:"vulnerabilities"`
	// ScanStatus signals whether the TLS probe ran to completion. Empty
	// (omitempty) preserves the legacy payload shape for healthy scans;
	// "partial_blocked" tells consumers that the target stopped responding
	// mid-probe (typically a WAF fingerprinting a legacy ClientHello), so
	// any ProtocolSupport row with Probe == ProbeAborted should be read as
	// "could not be tested" rather than "not offered".
	ScanStatus TLSScanStatus `json:"scan_status,omitempty"`
}

// SCTSummary describes observed SCTs without signature verification.
type SCTSummary struct {
	Count         int      `json:"count"`          // All received entries, including duplicates and unparsed entries.
	LogIDs        []string `json:"log_ids"`        // Unique lowercase hex IDs from structurally decoded v1 SCTs.
	UnparsedCount int      `json:"unparsed_count"` // Malformed entries or unsupported SCT versions.
}

// CertificateSCTs describes the leaf certificate's SCT extension.
// Nil on TLSReport means no leaf certificate was available.
type CertificateSCTs struct {
	SCTSummary
	Present    bool `json:"present"`
	ParseError bool `json:"parse_error"` // Count and IDs are unavailable when the extension framing is malformed.
}

// CipherPreference reports whose preference drives the negotiated cipher.
type CipherPreference string

// CipherPreference values.
const (
	CipherPreferenceUnknown CipherPreference = ""
	CipherPreferenceServer  CipherPreference = "server"
	CipherPreferenceClient  CipherPreference = "client"
)

// OCSPStatus is the parsed status of an OCSP-stapled response.
type OCSPStatus string

// OCSPStatus values.
const (
	OCSPStatusUnknown    OCSPStatus = ""
	OCSPStatusGood       OCSPStatus = "good"
	OCSPStatusRevoked    OCSPStatus = "revoked"
	OCSPStatusUnknownRev OCSPStatus = "unknown_to_responder"
	OCSPStatusParseError OCSPStatus = "parse_error"
	// OCSPStatusResponderError is a stapled non-successful response
	// (tryLater, internalError, …), which carries no certificate status.
	OCSPStatusResponderError OCSPStatus = "responder_error"
)

// SessionResumption reports whether a second TLS handshake resumes the
// session ticket / session ID issued by the first.
type SessionResumption string

// SessionResumption values.
const (
	SessionResumptionUnknown      SessionResumption = ""
	SessionResumptionSupported    SessionResumption = "supported"
	SessionResumptionNotSupported SessionResumption = "not_supported"
)

// PostQuantumKX reports support for the X25519MLKEM768 key exchange.
type PostQuantumKX string

// PostQuantumKX values. Unknown covers an untested or inconclusive probe.
const (
	PostQuantumKXUnknown      PostQuantumKX = ""
	PostQuantumKXSupported    PostQuantumKX = "supported"
	PostQuantumKXNotSupported PostQuantumKX = "not_supported"
)

// ChainTrust enumerates the outcome of certificate-chain validation.
type ChainTrust string

// ChainTrust values.
const (
	ChainTrustUnknown ChainTrust = ""
	ChainTrustTrusted ChainTrust = "trusted"
	// ChainTrustIncomplete means the chain validates only with an
	// intermediate the server did not send.
	ChainTrustIncomplete       ChainTrust = "incomplete"
	ChainTrustNoChain          ChainTrust = "no_chain"
	ChainTrustSelfSigned       ChainTrust = "self_signed"
	ChainTrustExpired          ChainTrust = "expired"
	ChainTrustHostnameMismatch ChainTrust = "hostname_mismatch"
	ChainTrustUntrusted        ChainTrust = "untrusted"
)

// TLSScores is the four-sub-score + final breakdown.
type TLSScores struct {
	Certificate     int `json:"certificate"`
	ProtocolSupport int `json:"protocol_support"`
	KeyExchange     int `json:"key_exchange"`
	CipherStrength  int `json:"cipher_strength"`
	Final           int `json:"final"`
}

// ProtocolSupport describes whether a single TLS/SSL version is offered.
type ProtocolSupport struct {
	Name    string `json:"name"`
	Offered bool   `json:"offered"`
	Probe   Probe  `json:"probe"`
}

// Cipher describes one negotiated or offered cipher suite.
type Cipher struct {
	Protocol string   `json:"protocol"`
	Name     string   `json:"name"`
	Code     string   `json:"code"`
	Strength int      `json:"strength"`
	AEAD     bool     `json:"aead"`
	PFS      bool     `json:"pfs"`
	Level    Severity `json:"level"`
}

// Certificate is one entry in the certification path (leaf → root).
type Certificate struct {
	Step       int       `json:"step"`
	Kind       string    `json:"kind"`
	CommonName string    `json:"cn"`
	Issuer     string    `json:"issuer"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	DaysLeft   int       `json:"days_left"`
	KeyAlg     string    `json:"key_alg"`
	KeyBits    int       `json:"key_bits,omitempty"`  // Public key size; 0 when unknown.
	KeyCurve   string    `json:"key_curve,omitempty"` // NIST curve of an ECDSA key, such as "P-256".
	SigAlg     string    `json:"sig_alg"`
	Serial     string    `json:"serial"`
	SHA256     string    `json:"sha256"`
	SAN        []string  `json:"san"`
	Revocation string    `json:"revocation"`
}

// VulnerabilityFinding records a presence-based check for a named TLS weakness.
// ID matches the corresponding catalog entry (e.g. "vuln.poodle"); Title is
// the human-readable label shown in reports.
type VulnerabilityFinding struct {
	ID    string   `json:"id"`
	Title string   `json:"title"`
	CVE   string   `json:"cve,omitempty"`
	State string   `json:"state"`
	Level Severity `json:"level"`
	Body  string   `json:"body"`
}

// HeadersReport is the scored summary of the HTTP-response headers
// observed during the scan. Core is the weighted six (CSP, HSTS, XFO,
// XCTO, Referrer-Policy, Permissions-Policy); Additional carries the
// bonus/malus signals (COOP/COEP/CORP, Server, Set-Cookie, ACAO).
type HeadersReport struct {
	Grade Grade `json:"grade"`
	Score int   `json:"score"`
	// StatusCode is the HTTP status of the graded response: the last one
	// received, after same-host redirects and any www-sibling re-probe.
	// It does not affect the score.
	StatusCode int `json:"status_code"`
	// OffHostRedirect is true when the graded response is itself a redirect
	// to another host, which the scan did not follow.
	OffHostRedirect bool `json:"off_host_redirect"`

	Core       map[string]HeaderResult `json:"core"`
	Additional AdditionalHeaders       `json:"additional"`
	// ProbedHost names the host whose response actually populated this
	// report when the original target redirected to a www-sibling
	// (e.g. cloudflare.com → www.cloudflare.com). Empty when the probe
	// stayed on the original host.
	ProbedHost string `json:"probed_host,omitempty"`
}

// HeaderResult is the evaluation of a single response header.
type HeaderResult struct {
	Present bool   `json:"present"`
	Value   string `json:"value,omitempty"`
	Status  Status `json:"status"`
}

// AdditionalHeaders aggregates the headers that contribute to bonus/malus
// scoring but are not part of the core six.
type AdditionalHeaders struct {
	Server                    *HeaderResult  `json:"server,omitempty"`
	SetCookie                 []CookieResult `json:"set-cookie,omitempty"`
	AccessControlAllowOrigin  *HeaderResult  `json:"access-control-allow-origin,omitempty"`
	CrossOriginOpenerPolicy   *HeaderResult  `json:"cross-origin-opener-policy,omitempty"`
	CrossOriginEmbedderPolicy *HeaderResult  `json:"cross-origin-embedder-policy,omitempty"`
	CrossOriginResourcePolicy *HeaderResult  `json:"cross-origin-resource-policy,omitempty"`
}

// CookieResult describes the flags found on a single Set-Cookie response.
type CookieResult struct {
	Name     string  `json:"name"`
	Secure   bool    `json:"secure"`
	HTTPOnly bool    `json:"httponly"`
	SameSite *string `json:"samesite"`
	Status   Status  `json:"status"`
}

// CustomFinding is one entry in the non-scoring custom-checks list
// (e.g. security.txt, robots.txt). The Details payload is
// finding-specific and is left opaque at this layer.
type CustomFinding struct {
	ID      string          `json:"id"`
	Title   string          `json:"title"`
	Status  Status          `json:"status"`
	Details json.RawMessage `json:"details,omitempty"`
}
