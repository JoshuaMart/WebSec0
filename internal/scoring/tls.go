package scoring

import (
	"strings"
	"time"

	"github.com/JoshuaMart/websec0/internal/headers"
	"github.com/JoshuaMart/websec0/internal/scan"
)

// P256CADistrust is when Chrome, Edge, Firefox and Apple platforms stop
// trusting certificate chains with an ECDSA P-256 CA key (announced by the
// Chrome Root Program on 3 December 2026, then by Microsoft, Mozilla and the
// Apple Root Program).
var P256CADistrust = time.Date(2027, time.March, 15, 0, 0, 0, 0, time.UTC)

// TLSFinal grades t as of now. See TLSFinalAt.
func TLSFinal(t *scan.TLSReport, h *scan.HeadersReport) (scan.TLSScores, scan.Grade) {
	return TLSFinalAt(t, h, time.Now())
}

// TLSFinalAt combines the four sub-scores via the formula, applies
// trust/protocol/cipher floors and finally enforces the strong-HSTS
// requirement for A+. A nil HeadersReport caps the grade at A even when
// the score would otherwise reach A+ (HSTS is unknown). at decides whether
// browsers' P-256 CA distrust is in force.
//
//	final = (cert × 0.30) + (((proto + kx + cipher) / 3) × 0.70)
func TLSFinalAt(t *scan.TLSReport, h *scan.HeadersReport, at time.Time) (scan.TLSScores, scan.Grade) {
	cert := CertificateScore(t)
	proto := ProtocolSupportScore(t)
	kx := KeyExchangeScore(t)
	cipher := CipherStrengthScore(t)

	final := int(0.30*float64(cert) + 0.70*float64(proto+kx+cipher)/3.0)
	if final < 0 {
		final = 0
	}
	if final > 100 {
		final = 100
	}

	scores := scan.TLSScores{
		Certificate:     cert,
		ProtocolSupport: proto,
		KeyExchange:     kx,
		CipherStrength:  cipher,
		Final:           final,
	}

	grade := TLSThresholds.Grade(final)
	grade = Worst(grade, trustFloor(t.ChainTrust))
	grade = Worst(grade, p256Floor(t.P256CAs, at))
	grade = Worst(grade, protocolFloor(t.Protocols))
	grade = Worst(grade, cipherFloor(t.Ciphers))

	if grade == scan.GradeAPlus && !hstsStrong(h) {
		grade = scan.GradeA
	}
	return scores, grade
}

func trustFloor(trust scan.ChainTrust) scan.Grade {
	switch trust {
	case scan.ChainTrustExpired,
		scan.ChainTrustSelfSigned,
		scan.ChainTrustHostnameMismatch,
		scan.ChainTrustUntrusted:
		return scan.GradeT
	case scan.ChainTrustIncomplete:
		// Browsers usually repair a missing intermediate, but stricter TLS
		// clients reject the chain.
		return scan.GradeB
	}
	return scan.GradeAPlus
}

// p256Floor caps the grade at T once browsers no longer trust chains with a
// P-256 CA key. Before that date the finding is a warning only.
func p256Floor(cas []string, at time.Time) scan.Grade {
	if len(cas) > 0 && !at.Before(P256CADistrust) {
		return scan.GradeT
	}
	return scan.GradeAPlus
}

func protocolFloor(protocols []scan.ProtocolSupport) scan.Grade {
	has := map[string]bool{}
	for _, p := range protocols {
		if p.Offered {
			has[p.Name] = true
		}
	}
	if has["SSL 2.0"] || has["SSL 3.0"] {
		return scan.GradeF
	}
	if has["TLS 1.0"] || has["TLS 1.1"] {
		return scan.GradeC
	}
	return scan.GradeAPlus
}

func cipherFloor(ciphers []scan.Cipher) scan.Grade {
	if len(ciphers) == 0 {
		return scan.GradeAPlus
	}
	anyPFS := false
	var has3DES, hasRC4, hasAnon, hasExport bool
	for _, c := range ciphers {
		if c.PFS {
			anyPFS = true
		}
		n := strings.ToUpper(c.Name)
		if strings.Contains(n, "3DES") {
			has3DES = true
		}
		if strings.Contains(n, "RC4") {
			hasRC4 = true
		}
		if strings.Contains(n, "_ANON") {
			hasAnon = true
		}
		if strings.Contains(n, "EXPORT") {
			hasExport = true
		}
	}
	if hasRC4 || hasAnon || hasExport {
		return scan.GradeF
	}
	if has3DES || !anyPFS {
		return scan.GradeC
	}
	return scan.GradeAPlus
}

// hstsStrong returns true when HSTS has max-age ≥ 1y and includeSubDomains,
// the same bar as a passing HSTS header. The preload directive is not
// required: hstspreload.org no longer recommends preloading, and the
// directive is read as a request to be listed.
func hstsStrong(h *scan.HeadersReport) bool {
	if h == nil {
		return false
	}
	r, ok := h.Core["strict-transport-security"]
	if !ok || !r.Present || r.Value == "" {
		return false
	}
	p := headers.ParseHSTS(r.Value)
	return p.MaxAge >= headers.MinHSTSMaxAge && p.IncludeSubDomains
}
