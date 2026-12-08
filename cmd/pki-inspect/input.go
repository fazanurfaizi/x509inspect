package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
)

// readFileLimited reads at most limit bytes and fails if the file is larger.
func readFileLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: limit is %d bytes", errInputTooLarge, limit)
	}

	return data, nil
}

// parseCertificates accepts either PEM with one or more CERTIFICATE blocks or a
// DER certificate bundle. Non-certificate PEM blocks (including private keys)
// are skipped and never returned.
func parseCertificates(data []byte) ([]*x509.Certificate, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errEmptyInput
	}

	var certs []*x509.Certificate
	rest := data
	sawPEM := false

	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		rest = next

		if block.Type != "CERTIFICATE" {
			continue
		}

		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PEM CERTIFICATE block: %w", err)
		}
		certs = append(certs, cert)
	}

	if len(certs) > 0 {
		return certs, nil
	}
	if sawPEM || bytes.Contains(data, []byte("-----BEGIN")) {
		return nil, errNoCertificates
	}

	certs, err := x509.ParseCertificates(data)
	if err != nil {
		return nil, fmt.Errorf("parse DER certificate: %w", err)
	}
	if len(certs) == 0 {
		return nil, errNoCertificates
	}

	return certs, nil
}

// parsePrivateKey accepts PKCS#8, PKCS#1, and SEC1 EC keys, either PEM-wrapped
// or raw DER. Encrypted keys are rejected with an explicit message rather than
// guessing a passphrase
func parsePrivateKey(data []byte) (crypto.Signer, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errEmptyInput
	}

	der := data
	if block, _ := pem.Decode(data); block != nil {
		if block.Type == "ENCRYPTED PRIVATE KEY" {
			return nil, errors.New("encrypted private keys are not supported; decrypt it to a temporary file first")
		}
		der = block.Bytes
	}

	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, errors.New("PKCS#8 key does not implement crypto.Signer")
		}
		return signer, nil
	}

	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}

	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}

	return nil, errors.New("unsupported private key format (want PKCS#8, PKCS#1, or SEC1 EC)")
}
