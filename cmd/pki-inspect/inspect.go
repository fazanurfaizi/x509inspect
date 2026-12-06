package main

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const (
	exitValid            = 0
	exitUsageOrParse     = 1
	exitChainInvalid     = 2
	exitHostnameMismatch = 3
	exitExpired          = 4
	exitRevoked          = 5
	exitKeyMismatch      = 6
)

// maxInputBytes caps how muct of a certificate file is read.
// x.509 material is small; an unbounded read is an easy way to turn
// a diagnostic tool into a memory-exhaustion target.
const maxInputBytes = 4 << 20 // 4 MiB

var (
	errEmptyInput     = errors.New("input is empty")
	errInputTooLarge  = errors.New("input is too large")
	errNoCertificates = errors.New("no CERTIFICATE PEM block or DER certificate found")
)

// Options contains the inputs for one inspection run.
type Options struct {
	CertPath string
}

// Result is the stable, JSON-encodable output model.
type Result struct {
	Certificate  CertInfo         `json:"certificate"`
	Chain        []CertInfo       `json:"chain,omitempty"`
	Verification VerificationInfo `json:"verification"`
	ExitCode     int              `json:"exit_code"`
	Error        string           `json:"error,omitempty"`
}

// CertInfo is a deliberately bounded view of a certificate. It never contains
// Raw bytes, private key material, or full extension bodies.
type CertInfo struct {
	Subject                     string    `json:"subject"`
	Issuer                      string    `json:"issuer"`
	SerialNumber                string    `json:"serial_number"`
	NotBefore                   time.Time `json:"not_before"`
	NotAfter                    time.Time `json:"not_after"`
	DNSNames                    []string  `json:"dns_names,omitempty"`
	IPAddresses                 []string  `json:"ip_addresses,omitempty"`
	URIs                        []string  `json:"uris,omitempty"`
	EmailAddresses              []string  `json:"email_address,omitempty"`
	KeyUsage                    []string  `json:"key_usage,omitempty"`
	ExtKeyUsage                 []string  `json:"ext_key_usage,omitempty"`
	IsCA                        bool      `json:"is_ca"`
	BasicConstraintsValid       bool      `json:"basic_constraints_valid"`
	MaxPathLen                  int       `json:"max_path_len,omitempty"`
	MaxPathLenZero              bool      `json:"max_path_len_zero,omitempty"`
	SubjectKeyID                string    `json:"subject_key_id,omitempty"`
	AuthorityKeyID              string    `json:"authority_key_id,omitempty"`
	SignatureAlgorithm          string    `json:"signature_algorithm"`
	PublicKeyAlgorithm          string    `json:"public_key_algorithm"`
	CRLDistributionPoints       []string  `json:"crl_distribution_points,omitempty"`
	OCSPServer                  []string  `json:"ocsp_servers,omitempty"`
	IssuingCertificateURL       []string  `json:"issuing_certificate_urls,omitempty"`
	UnhandledCriticalExtensions []string  `json:"unhandled_critical_extensions,omitempty"`
}

// VerificationInfo is intentionally explicit about whether a check ran.
// "Not checked" must never look like "checked and valid"
type VerificationInfo struct {
	Checked bool   `json:"checked"`
	Valid   bool   `json:"valid"`
	Detail  string `json:"detail,omitempty"`
}

// Inspect parses the leaf certificate and builds the result model.
func Inspect(opts Options) Result {
	res := Result{ExitCode: exitUsageOrParse}

	if strings.TrimSpace(opts.CertPath) == "" {
		res.Error = "-cert is required"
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

	res.Certificate = toCertInfo(certs[0])
	for _, cert := range certs[1:] {
		res.Chain = append(res.Chain, toCertInfo(cert))
	}

	res.Verification = VerificationInfo{
		Checked: false,
		Valid:   false,
		Detail:  "stage 0 only parses certificates; chain, hostname, EKU, key match, and OCSP checks are not implemented",
	}

	res.ExitCode = exitUsageOrParse
	res.Error = "certificates parsed, but verification is not implemented yet (stage 0)"

	return res
}

// readFileLimited reads at most limit bytes and failes if the file is larger.
func readFileLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	defer func() {
		err = f.Close()
	}()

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

func toCertInfo(cert *x509.Certificate) CertInfo {
	serial := ""
	if cert.SerialNumber != nil {
		serial = cert.SerialNumber.Text(16)
	}

	info := CertInfo{
		Subject:                     cert.Subject.String(),
		Issuer:                      cert.Issuer.String(),
		SerialNumber:                serial,
		NotBefore:                   cert.NotBefore,
		NotAfter:                    cert.NotAfter,
		DNSNames:                    append([]string(nil), cert.DNSNames...),
		EmailAddresses:              append([]string(nil), cert.EmailAddresses...),
		KeyUsage:                    keyUsageStrings(cert.KeyUsage),
		ExtKeyUsage:                 extKeyUsageStrings(cert.ExtKeyUsage),
		IsCA:                        cert.IsCA,
		BasicConstraintsValid:       cert.BasicConstraintsValid,
		MaxPathLen:                  cert.MaxPathLen,
		MaxPathLenZero:              cert.MaxPathLenZero,
		SubjectKeyID:                hexString(cert.SubjectKeyId),
		AuthorityKeyID:              hexString(cert.AuthorityKeyId),
		SignatureAlgorithm:          cert.SignatureAlgorithm.String(),
		PublicKeyAlgorithm:          cert.PublicKeyAlgorithm.String(),
		CRLDistributionPoints:       append([]string(nil), cert.CRLDistributionPoints...),
		OCSPServer:                  append([]string(nil), cert.OCSPServer...),
		IssuingCertificateURL:       append([]string(nil), cert.IssuingCertificateURL...),
		UnhandledCriticalExtensions: make([]string, 0, len(cert.UnhandledCriticalExtensions)),
	}

	for _, ip := range cert.IPAddresses {
		info.IPAddresses = append(info.IPAddresses, ip.String())
	}

	for _, uri := range cert.URIs {
		if uri != nil {
			info.URIs = append(info.URIs, uri.String())
		}
	}

	for _, oid := range cert.UnhandledCriticalExtensions {
		info.UnhandledCriticalExtensions = append(info.UnhandledCriticalExtensions, oid.String())
	}

	return info
}

func hexString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func keyUsageStrings(ku x509.KeyUsage) []string {
	if ku == 0 {
		return nil
	}

	known := []struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "digitalSignature"},
		{x509.KeyUsageContentCommitment, "contentCommitment"},
		{x509.KeyUsageKeyEncipherment, "keyEncipherment"},
		{x509.KeyUsageDataEncipherment, "dataEncipherment"},
		{x509.KeyUsageKeyAgreement, "keyAgreement"},
		{x509.KeyUsageCertSign, "certSign"},
		{x509.KeyUsageCRLSign, "crlSign"},
		{x509.KeyUsageEncipherOnly, "encipherOnly"},
		{x509.KeyUsageDecipherOnly, "decipherOnly"},
	}

	var out []string
	for _, entry := range known {
		if ku&entry.bit != 0 {
			out = append(out, entry.name)
		}
	}

	return out
}

func extKeyUsageStrings(usages []x509.ExtKeyUsage) []string {
	if len(usages) == 0 {
		return nil
	}

	out := make([]string, 0, len(usages))
	for _, usage := range usages {
		out = append(out, extKeyUsageString(usage))
	}
	return out
}

func extKeyUsageString(usage x509.ExtKeyUsage) string {
	switch usage {
	case x509.ExtKeyUsageAny:
		return "any"
	case x509.ExtKeyUsageServerAuth:
		return "serverAuth"
	case x509.ExtKeyUsageClientAuth:
		return "clientAuth"
	case x509.ExtKeyUsageCodeSigning:
		return "codeSigning"
	case x509.ExtKeyUsageEmailProtection:
		return "emailProtection"
	case x509.ExtKeyUsageIPSECEndSystem:
		return "ipsecEndSystem"
	case x509.ExtKeyUsageIPSECTunnel:
		return "ipsecTunnel"
	case x509.ExtKeyUsageIPSECUser:
		return "ipsecUser"
	case x509.ExtKeyUsageTimeStamping:
		return "timeStamping"
	case x509.ExtKeyUsageOCSPSigning:
		return "ocspSigning"
	case x509.ExtKeyUsageMicrosoftServerGatedCrypto:
		return "microsoftServerGatedCrypto"
	case x509.ExtKeyUsageNetscapeServerGatedCrypto:
		return "netscapeServerGatedCrypto"
	case x509.ExtKeyUsageMicrosoftCommercialCodeSigning:
		return "microsoftCommercialCodeSigning"
	case x509.ExtKeyUsageMicrosoftKernelCodeSigning:
		return "microsoftKernelCodeSigning"
	default:
		return fmt.Sprintf("unknown(%d)", int(usage))
	}
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pki-inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var certPath string
	var asJSON bool

	fs.StringVar(&certPath, "cert", "", "leaf certificate file (PEM or DER); required")
	fs.BoolVar(&asJSON, "json", false, "write machine-readable JSON to stdout")

	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: pki-inspect -cert <file> [-json]")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "Stage 0 parses a certificate and points its fields.")
		fmt.Fprintln(stderr, "It does not verify chain, hostname, EKU, key match, CRL, or OCSP yet.")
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

	res := Inspect(Options{CertPath: certPath})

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
	if len(res.Chain) > 0 {
		fmt.Fprintf(w, "Chain certs:    %d\n", len(res.Chain))
	}
	if res.Verification.Detail != "" {
		fmt.Fprintf(w, "Verification:   %s\n", res.Verification.Detail)
	}
	fmt.Fprintf(w, "Exit code:      %d\n", res.ExitCode)
}
