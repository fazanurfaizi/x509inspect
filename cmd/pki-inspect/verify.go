package main

import (
	"crypto/x509"
	"errors"
)

func classifyVerifyError(err error) int {
	var hostNameErr x509.HostnameError
	if errors.As(err, &hostNameErr) {
		return exitHostnameMismatch
	}

	var invalidErr x509.CertificateInvalidError
	if errors.As(err, &invalidErr) {
		if invalidErr.Reason == x509.Expired {
			return exitExpired
		}
		return exitChainInvalid
	}

	return exitChainInvalid
}
