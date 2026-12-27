package protocol

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"
)

const tlsExportLabel = "lansend-auth-v2"

// NewEphemeralServerTLSConfig generates an in-memory self-signed ECDSA P-256 certificate
// for TLS 1.3. Authenticity is cryptographically bound via PIN HMAC over ExportKeyingMaterial.
func NewEphemeralServerTLSConfig() (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ecdsa key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "lansend-ephemeral"},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create certificate: %w", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}, nil
}

// NewClientTLSConfig returns a TLS 1.3 client config.
// Certificate verification is intentionally performed via PIN channel binding (ExportKeyingMaterial)
// immediately after the TLS handshake, preventing MITM without requiring CA setup.
func NewClientTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // Authenticated via mutual HMAC over ExportKeyingMaterial
	}
}

// ChannelBinding derives a 32-byte channel binding token if conn is a *tls.Conn,
// or returns 32 zero bytes for plaintext TCP connections.
func ChannelBinding(conn net.Conn) ([]byte, error) {
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return make([]byte, 32), nil
	}
	state := tc.ConnectionState()
	if !state.HandshakeComplete {
		return nil, errors.New("TLS handshake not complete")
	}
	ekm, err := state.ExportKeyingMaterial(tlsExportLabel, nil, 32)
	if err != nil {
		return nil, fmt.Errorf("export keying material: %w", err)
	}
	return ekm, nil
}
