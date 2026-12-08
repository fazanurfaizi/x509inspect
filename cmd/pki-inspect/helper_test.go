package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

type testChain struct {
	root     *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	rootDER  []byte
	inter    *x509.Certificate
	interKey *ecdsa.PrivateKey
	interDER []byte
	leaf     *x509.Certificate
	leafKey  *ecdsa.PrivateKey
	leafDER  []byte
}

func testCertificate(t *testing.T, template *x509.Certificate) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	if template.SerialNumber == nil {
		template.SerialNumber = big.NewInt(1)
	}

	if template.NotBefore.IsZero() {
		template.NotBefore = time.Now().Add(-time.Hour)
	}

	if template.NotAfter.IsZero() {
		template.NotAfter = time.Now().Add(time.Hour)
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return der, key
}

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	return path
}

func contains(values []string, want string) bool {
	return slices.ContainsFunc(values, func(v string) bool {
		return v == want
	})
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

func mustCreate(t *testing.T, template, parent *x509.Certificate, key, parentKey *ecdsa.PrivateKey) []byte {
	t.Helper()

	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return der
}

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

func keyPEM(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func newTestChain(t *testing.T, mutateLeaf func(*x509.Certificate)) *testChain {
	t.Helper()

	now := time.Now()

	rootKey := mustKey(t)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER := mustCreate(t, rootTemplate, rootTemplate, rootKey, rootKey)

	interKey := mustKey(t)
	interTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	interDER := mustCreate(t, interTemplate, mustParse(t, rootDER), interKey, rootKey)

	leafKey := mustKey(t)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if mutateLeaf != nil {
		mutateLeaf(leafTemplate)
	}
	leafDER := mustCreate(t, leafTemplate, mustParse(t, interDER), leafKey, interKey)

	return &testChain{
		root:     mustParse(t, rootDER),
		rootKey:  rootKey,
		rootDER:  rootDER,
		inter:    mustParse(t, interDER),
		interKey: interKey,
		interDER: interDER,
		leaf:     mustParse(t, leafDER),
		leafKey:  leafKey,
		leafDER:  leafDER,
	}
}

func (c *testChain) writeFiles(t *testing.T) (leafPath, rootPath, interPath string) {
	t.Helper()

	return writeTemp(t, "leaf.pem", certPEM(c.leafDER)),
		writeTemp(t, "root.pem", certPEM(c.rootDER)),
		writeTemp(t, "inter.pem", certPEM(c.interDER))
}
