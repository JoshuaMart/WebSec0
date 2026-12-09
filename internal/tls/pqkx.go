package tls

import (
	"context"
	stdtls "crypto/tls"

	"github.com/JoshuaMart/websec0/internal/safehttp"
	"github.com/JoshuaMart/websec0/internal/scan"
)

// detectPostQuantumKX offers only the hybrid X25519MLKEM768 group in a
// TLS 1.3 handshake. A server without it answers with a handshake_failure
// alert, since no other group is offered. A timeout, reset or closed
// connection is inconclusive: some middleboxes drop the larger ClientHello.
func detectPostQuantumKX(ctx context.Context, target *safehttp.Target) scan.PostQuantumKX {
	state, err := attemptHandshake(ctx, target, handshakeOpts{
		MinVersion:       stdtls.VersionTLS13,
		MaxVersion:       stdtls.VersionTLS13,
		CurvePreferences: []stdtls.CurveID{stdtls.X25519MLKEM768},
	})
	return classifyPostQuantumKX(state.CurveID, err)
}

func classifyPostQuantumKX(curve stdtls.CurveID, err error) scan.PostQuantumKX {
	if err != nil {
		if classifyErr(err) == "tls_alert" {
			return scan.PostQuantumKXNotSupported
		}
		return scan.PostQuantumKXUnknown
	}
	if curve == stdtls.X25519MLKEM768 {
		return scan.PostQuantumKXSupported
	}
	return scan.PostQuantumKXUnknown
}

// offered reports whether the named protocol was observed as offered.
func offered(protocols []scan.ProtocolSupport, name string) bool {
	for _, p := range protocols {
		if p.Name == name {
			return p.Offered
		}
	}
	return false
}
