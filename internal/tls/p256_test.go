package tls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"slices"
	"testing"

	"github.com/JoshuaMart/websec0/internal/scan"
)

func newKey(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	var (
		key crypto.Signer
		err error
	)
	switch kind {
	case "P-256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "P-384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "RSA":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestP256CAs(t *testing.T) {
	rootKey, p256Key, p384Key, leafKey := newKey(t, "P-384"), newKey(t, "P-256"), newKey(t, "P-384"), newKey(t, "P-256")
	root := createCert(t, caTemplate("Root R4", 1), caTemplate("Root R4", 1), rootKey.Public(), rootKey)
	p256 := createCert(t, caTemplate("WE1", 2), root, p256Key.Public(), rootKey)
	p384 := createCert(t, caTemplate("YE1", 3), root, p384Key.Public(), rootKey)
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(4), NotBefore: root.NotBefore, NotAfter: root.NotAfter}
	leafFromP256 := createCert(t, leafTemplate, p256, leafKey.Public(), p256Key)
	leafFromP384 := createCert(t, leafTemplate, p384, leafKey.Public(), p384Key)

	cases := []struct {
		name   string
		paths  [][]*x509.Certificate
		served []*x509.Certificate
		want   []string
	}{
		{"no chain", nil, nil, nil},
		{"P-256 intermediate on the verified path", [][]*x509.Certificate{{leafFromP256, p256, root}}, []*x509.Certificate{leafFromP256, p256}, []string{"WE1"}},
		{"P-256 leaf key alone is not a CA", [][]*x509.Certificate{{leafFromP384, p384, root}}, []*x509.Certificate{leafFromP384, p384}, []string{}},
		{"another verified path avoids the P-256 CA", [][]*x509.Certificate{{leafFromP256, p256, root}, {leafFromP384, p384, root}}, nil, []string{}},
		{"untrusted chain falls back to served CAs", nil, []*x509.Certificate{leafFromP256, p256}, []string{"WE1"}},
		{"leaf only", nil, []*x509.Certificate{leafFromP256}, []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := p256CAs(tc.paths, tc.served)
			if (got == nil) != (tc.want == nil) || !slices.Equal(got, tc.want) {
				t.Errorf("p256CAs = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestMapChainKeySize(t *testing.T) {
	rsaKey, p256Key := newKey(t, "RSA"), newKey(t, "P-256")
	rsaCA := createCert(t, caTemplate("RSA CA", 1), caTemplate("RSA CA", 1), rsaKey.Public(), rsaKey)
	ecCA := createCert(t, caTemplate("EC CA", 2), rsaCA, p256Key.Public(), rsaKey)
	chain := mapChain([]*x509.Certificate{ecCA, rsaCA})
	want := []scan.Certificate{{KeyBits: 256, KeyCurve: "P-256"}, {KeyBits: 2048}}
	for i, c := range chain {
		if c.KeyBits != want[i].KeyBits || c.KeyCurve != want[i].KeyCurve {
			t.Errorf("cert %d: key %d %q, want %d %q", i, c.KeyBits, c.KeyCurve, want[i].KeyBits, want[i].KeyCurve)
		}
	}
}
