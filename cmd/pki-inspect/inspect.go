package main

import (
	"crypto/x509"
	"fmt"
	"strings"
	"time"
)

// Inspect parses the leaf certificate, optionally compares a private key, and
// verifies chain, hostname, and EKU. It never writes key material anywhere.
func Inspect(opts Options) Result {
	res := Result{ExitCode: exitUsageOrParse}

	if strings.TrimSpace(opts.CertPath) == "" {
		res.Error = "-cert is required"
		return res
	}

	keyUsages, err := keyUsagesForPurpose(opts.Purpose)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	data, err := readFileLimited(opts.CertPath, maxInputBytes)
	if err != nil {
		res.Error = fmt.Sprintf("read %s: %v", opts.CertPath, err)
		return res
	}

	certs, err := parseCertificates(data)
	if err != nil {
		res.Error = fmt.Sprintf("parse %s: %v", opts.CertPath, err)
		return res
	}

	leaf := certs[0]
	res.Certificate = toCertInfo(leaf)
	for _, cert := range certs[1:] {
		res.Chain = append(res.Chain, toCertInfo(cert))
	}

	// private-key match. Report a mismatch as a failure of its own.
	// even if chain verification would otherwise pass.
	keyMismatch := false
	if strings.TrimSpace(opts.KeyPath) != "" {
		keyData, err := readFileLimited(opts.KeyPath, maxInputBytes)
		if err != nil {
			res.Error = fmt.Sprintf("read %s: %v", opts.KeyPath, err)
			return res
		}

		signer, err := parsePrivateKey(keyData)
		if err != nil {
			res.Error = fmt.Sprintf("parse %s: %v", opts.KeyPath, err)
			return res
		}

		matches, err := publicKeysEqual(signer.Public(), leaf.PublicKey)
		if err != nil {
			res.Error = fmt.Sprintf("compare keys: %v", err)
			return res
		}

		res.Key = &KeyInfo{
			Matches:   matches,
			Algorithm: leaf.PublicKeyAlgorithm.String(),
		}

		if !matches {
			keyMismatch = true
			res.Key.Detail = "certificate public key does not match the supplied private key"
		}
	}

	// chain, hostname, and EKU.
	roots, err := loadRoots(opts.CAPath)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	intermediates, err := loadIntermediates(certs[1:], opts.IntermediatePath)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	verifyAt := opts.At
	if verifyAt.IsZero() {
		verifyAt = time.Now()
	}

	chains, verifyErr := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		DNSName:       opts.Host,
		KeyUsages:     keyUsages,
		CurrentTime:   verifyAt,
	})

	res.Verification.Checked = true
	if verifyErr != nil {
		res.Verification.Valid = false
		res.Verification.Detail = verifyErr.Error()
		res.Error = verifyErr.Error()
		res.ExitCode = classifyVerifyError(verifyErr)
		if keyMismatch {
			res.ExitCode = exitKeyMismatch
			res.Error = fmt.Sprintf("%s; verification also failed: %v", res.Key.Detail, verifyErr)
		}
		return res
	}

	res.Verification.Valid = true
	res.Verification.Detail = fmt.Sprintf("verified at %s", verifyAt.UTC().Format(time.RFC3339))
	if len(chains) > 0 {
		res.Verification.Detail = fmt.Sprintf(
			"verified %d certificate(s) in path at %s",
			len(chains[0]),
			verifyAt.UTC().Format(time.RFC3339),
		)
	}

	if keyMismatch {
		res.ExitCode = exitKeyMismatch
		res.Error = res.Key.Detail
		return res
	}

	res.ExitCode = exitValid

	return res
}
