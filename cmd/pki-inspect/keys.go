package main

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"strings"
)

func keyUsagesForPurpose(purpose string) ([]x509.ExtKeyUsage, error) {
	switch strings.ToLower(strings.TrimSpace(purpose)) {
	case "", "server":
		return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil
	case "client":
		return []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil
	case "any":
		return []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, nil
	default:
		return nil, fmt.Errorf("unknown -purpose %q (want server, client, or any)", purpose)
	}
}

func publicKeysEqual(a, b any) (bool, error) {
	aDer, err := x509.MarshalPKIXPublicKey(a)
	if err != nil {
		return false, fmt.Errorf("marshal certificate key: %w", err)
	}

	bDer, err := x509.MarshalPKIXPublicKey(b)
	if err != nil {
		return false, fmt.Errorf("marshal certificate key: %w", err)
	}

	return bytes.Equal(aDer, bDer), nil
}
