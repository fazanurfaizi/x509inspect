package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"
)

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pki-inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		certPath  string
		keyPath   string
		caPath    string
		interPath string
		host      string
		purpose   string
		atRaw     string
		asJSON    bool
	)

	fs.StringVar(&certPath, "cert", "", "leaf certificate file (PEM or DER); required")
	fs.StringVar(&keyPath, "key", "", "private key file to compare against the leaf")
	fs.StringVar(&caPath, "ca", "", "trust anchor file (PEM or DER); default system roots")
	fs.StringVar(&interPath, "intermediate", "", "intermediate CA file (PEM or DER)")
	fs.StringVar(&host, "host", "", "hostname to verify against SAN")
	fs.StringVar(&purpose, "purpose", "server", "verification purpose: server, client, or any")
	fs.StringVar(&atRaw, "at", "", "verification time in RFC3339 (default: now)")
	fs.BoolVar(&asJSON, "json", false, "write machine-readable JSON to stdout")

	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: pki-inspect -cert <file> [-key <file>] [-ca <file>] [-intermediate <file>]")
		fmt.Fprintln(stderr, "                    [-host <name>] [-purpose server|client|any] [-at RFC3339] [-json]")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "Parses a certificate, compares an optional private key, and verifies")
		fmt.Fprintln(stderr, "chain, hostname, and EKU. Revocation (CRL/OCSP) is not checked yet.")
		fmt.Fprintln(stderr)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return exitUsageOrParse
	}

	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "pki-inspect: unexpected positional arguments: %v\n", fs.Args())
		fs.Usage()
		return exitUsageOrParse
	}

	if strings.TrimSpace(certPath) == "" {
		fmt.Fprintln(stderr, "pki-inspect: -cert is required")
		fs.Usage()
		return exitUsageOrParse
	}

	if _, err := keyUsagesForPurpose(purpose); err != nil {
		fmt.Fprintf(stderr, "pki-inspect: %v\n", err)
		fs.Usage()
		return exitUsageOrParse
	}

	var at time.Time
	if strings.TrimSpace(atRaw) != "" {
		parsed, err := time.Parse(time.RFC3339, atRaw)
		if err != nil {
			fmt.Fprintf(stderr, "pki-inspect: invalid -at %q (want RFC3339): %v\n", atRaw, err)
			return exitUsageOrParse
		}
		at = parsed
	}

	res := Inspect(Options{
		CertPath:         certPath,
		KeyPath:          keyPath,
		CAPath:           caPath,
		IntermediatePath: interPath,
		Host:             host,
		Purpose:          purpose,
		At:               at,
	})

	if asJSON {
		if err := writeJSON(stdout, res); err != nil {
			fmt.Fprintf(stderr, "pki-inspect: write JSON: %v\n", err)
			return exitUsageOrParse
		}
	} else {
		writeText(stdout, res)
	}

	if res.ExitCode != exitValid {
		fmt.Fprintf(stderr, "pki-inspect: %s\n", res.Error)
	}

	return res.ExitCode
}

func writeJSON(w io.Writer, res Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

func writeText(w io.Writer, res Result) {
	if res.Certificate.Subject == "" && res.Error != "" {
		fmt.Fprintf(w, "error: %s\n", res.Error)
		return
	}

	c := res.Certificate
	fmt.Fprintf(w, "Subject:        %s\n", c.Subject)
	fmt.Fprintf(w, "Issuer:         %s\n", c.Issuer)
	fmt.Fprintf(w, "Serial (hex):   %s\n", c.SerialNumber)
	fmt.Fprintf(w, "Not before:     %s\n", c.NotBefore.Format(time.RFC3339))
	fmt.Fprintf(w, "Not after:      %s\n", c.NotAfter.Format(time.RFC3339))
	fmt.Fprintf(w, "Public key:     %s\n", c.PublicKeyAlgorithm)
	fmt.Fprintf(w, "Signature:      %s\n", c.SignatureAlgorithm)
	fmt.Fprintf(w, "CA:             %t\n", c.IsCA)
	if c.BasicConstraintsValid {
		fmt.Fprintf(w, "Path length:    %d\n", c.MaxPathLen)
	}
	if len(c.DNSNames) > 0 {
		fmt.Fprintf(w, "DNS SANs:       %s\n", strings.Join(c.DNSNames, ", "))
	}
	if len(c.IPAddresses) > 0 {
		fmt.Fprintf(w, "IP SANs:        %s\n", strings.Join(c.IPAddresses, ", "))
	}
	if len(c.URIs) > 0 {
		fmt.Fprintf(w, "URI SANs:       %s\n", strings.Join(c.URIs, ", "))
	}
	if len(c.EmailAddresses) > 0 {
		fmt.Fprintf(w, "Email SANs:     %s\n", strings.Join(c.EmailAddresses, ", "))
	}
	if len(c.KeyUsage) > 0 {
		fmt.Fprintf(w, "Key usage:      %s\n", strings.Join(c.KeyUsage, ", "))
	}
	if len(c.ExtKeyUsage) > 0 {
		fmt.Fprintf(w, "Extended usage: %s\n", strings.Join(c.ExtKeyUsage, ", "))
	}
	if c.SubjectKeyID != "" {
		fmt.Fprintf(w, "Subject key ID: %s\n", c.SubjectKeyID)
	}
	if c.AuthorityKeyID != "" {
		fmt.Fprintf(w, "Authority key:  %s\n", c.AuthorityKeyID)
	}
	if len(c.CRLDistributionPoints) > 0 {
		fmt.Fprintf(w, "CRL DP:         %s\n", strings.Join(c.CRLDistributionPoints, ", "))
	}
	if len(c.OCSPServer) > 0 {
		fmt.Fprintf(w, "OCSP:           %s\n", strings.Join(c.OCSPServer, ", "))
	}
	if len(c.IssuingCertificateURL) > 0 {
		fmt.Fprintf(w, "AIA issuer:     %s\n", strings.Join(c.IssuingCertificateURL, ", "))
	}
	if len(c.UnhandledCriticalExtensions) > 0 {
		fmt.Fprintf(w, "Critical ext:   %s\n", strings.Join(c.UnhandledCriticalExtensions, ", "))
	}
	if res.Key != nil {
		status := "mismatch"
		if res.Key.Matches {
			status = "match"
		}
		fmt.Fprintf(w, "Private key:    %s\n", status)
	}
	if len(res.Chain) > 0 {
		fmt.Fprintf(w, "Chain certs:    %d\n", len(res.Chain))
	}
	if res.Verification.Checked {
		status := "invalid"
		if res.Verification.Valid {
			status = "valid"
		}
		fmt.Fprintf(w, "Verification:   %s - %s\n", status, res.Verification.Detail)
	} else {
		fmt.Fprintln(w, "Verification:   not checked")
	}
	fmt.Fprintf(w, "Exit code:      %d\n", res.ExitCode)
}
