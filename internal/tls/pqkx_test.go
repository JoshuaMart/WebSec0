package tls

import (
	"context"
	stdtls "crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/JoshuaMart/websec0/internal/scan"
)

func TestProbePostQuantumKX(t *testing.T) {
	cases := []struct {
		name string
		cfg  *stdtls.Config
		want scan.PostQuantumKX
	}{
		{"hybrid offered", &stdtls.Config{CurvePreferences: []stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.X25519}}, scan.PostQuantumKXSupported},
		{"classical only", &stdtls.Config{CurvePreferences: []stdtls.CurveID{stdtls.X25519, stdtls.CurveP256}}, scan.PostQuantumKXNotSupported},
		{"no TLS 1.3", &stdtls.Config{MaxVersion: stdtls.VersionTLS12}, scan.PostQuantumKXUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
			srv.TLS = tc.cfg
			srv.StartTLS()
			defer srv.Close()

			report := Probe(context.Background(), makeTargetForServer(t, srv), Options{})
			if report.PostQuantumKX != tc.want {
				t.Errorf("PostQuantumKX = %q, want %q", report.PostQuantumKX, tc.want)
			}
		})
	}
}

func TestClassifyPostQuantumKX(t *testing.T) {
	if got := classifyPostQuantumKX(stdtls.X25519MLKEM768, nil); got != scan.PostQuantumKXSupported {
		t.Errorf("hybrid handshake = %q", got)
	}
	if got := classifyPostQuantumKX(stdtls.X25519, nil); got != scan.PostQuantumKXUnknown {
		t.Errorf("classical handshake = %q, want unknown", got)
	}
	if got := classifyPostQuantumKX(0, errors.New("remote error: tls: handshake failure")); got != scan.PostQuantumKXNotSupported {
		t.Errorf("alert = %q, want not_supported", got)
	}
	if got := classifyPostQuantumKX(0, fakeTimeoutErr{}); got != scan.PostQuantumKXUnknown {
		t.Errorf("timeout = %q, want unknown", got)
	}
}
