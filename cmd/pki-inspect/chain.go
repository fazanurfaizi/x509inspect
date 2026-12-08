package main

import (
	"crypto/x509"
	"fmt"
	"strings"
)

func loadRoots(path string) (*x509.CertPool, error) {
	if strings.TrimSpace(path) == "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("load system roots: %w", err)
		}
		return pool, nil
	}

	data, err := readFileLimited(path, maxInputBytes)
	if err != nil {
		return nil, fmt.Errorf("read CA file %s: %w", path, err)
	}

	certs, err := parseCertificates(data)
	if err != nil {
		return nil, fmt.Errorf("parse CA file %s: %w", path, err)
	}

	pool := x509.NewCertPool()
	for _, cert := range certs {
		pool.AddCert(cert)
	}

	return pool, nil
}

func loadIntermediates(embedded []*x509.Certificate, path string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for _, cert := range embedded {
		pool.AddCert(cert)
	}

	if strings.TrimSpace(path) == "" {
		return pool, nil
	}

	data, err := readFileLimited(path, maxInputBytes)
	if err != nil {
		return nil, fmt.Errorf("read intermediate file %s: %w", path, err)
	}

	certs, err := parseCertificates(data)
	if err != nil {
		return nil, fmt.Errorf("parse intermediate file %s: %w", path, err)
	}

	for _, cert := range certs {
		pool.AddCert(cert)
	}

	return pool, nil
}
