package main

import "time"

// Options contains the inputs for one inspection run.
type Options struct {
	CertPath         string
	KeyPath          string
	CAPath           string
	IntermediatePath string
	Host             string
	Purpose          string
	At               time.Time
}

// Result is the stable, JSON-encodable output model.
type Result struct {
	Certificate  CertInfo         `json:"certificate"`
	Chain        []CertInfo       `json:"chain,omitempty"`
	Key          *KeyInfo         `json:"key,omitempty"`
	Verification VerificationInfo `json:"verification"`
	ExitCode     int              `json:"exit_code"`
	Error        string           `json:"error,omitempty"`
}

// KeyInfo records the private-key comparison, if -key was supplied.
type KeyInfo struct {
	Matches   bool   `json:"matches"`
	Algorithm string `json:"algorithm,omitempty"`
	Detail    string `json:"detail,omitempty"`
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
	EmailAddresses              []string  `json:"email_addresses,omitempty"`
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
// "Not checked" must never look like "checked and valid".
type VerificationInfo struct {
	Checked bool   `json:"checked"`
	Valid   bool   `json:"valid"`
	Detail  string `json:"detail,omitempty"`
}
