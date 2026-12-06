package monitor

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// Identity is the console's client certificate. Agents that list its key
// (the certificate's SHA-256 fingerprint) accept this console from any
// address and refuse every other client during the TLS handshake.
type Identity struct {
	Cert tls.Certificate
	Key  string // fingerprint, 64 hex characters
}

// LoadIdentity reads the console's certificate from Dir, creating it on first
// use. The private key is sealed with DPAPI for the Windows user, like the
// tokens.
func LoadIdentity() (*Identity, error) {
	dir, err := Dir()
	if err != nil {
		return nil, err
	}
	certPath := filepath.Join(dir, "console.crt")
	keyPath := filepath.Join(dir, "console.key")
	certPEM, cerr := os.ReadFile(certPath)
	sealed, kerr := os.ReadFile(keyPath)
	if errors.Is(cerr, fs.ErrNotExist) && errors.Is(kerr, fs.ErrNotExist) {
		return createIdentity(dir, certPath, keyPath)
	}
	if cerr != nil {
		return nil, cerr
	}
	if kerr != nil {
		return nil, kerr
	}
	keyPEM, err := unseal(string(sealed))
	if err != nil {
		return nil, err
	}
	return identityFrom(certPEM, []byte(keyPEM))
}

func identityFrom(certPEM, keyPEM []byte) (*Identity, error) {
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(c.Certificate[0])
	return &Identity{Cert: c, Key: hex.EncodeToString(sum[:])}, nil
}

func createIdentity(dir, certPath, keyPath string) (*Identity, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "argus-console"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(20, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	sealed, err := seal(string(keyPEM))
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, []byte(sealed), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, err
	}
	return identityFrom(certPEM, keyPEM)
}
