package main

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"net/url"
	"testing"
)

func TestCertInfoMapsSANsAndExtensions(t *testing.T) {
	uri, err := url.Parse("spiffe://example.test/service")
	if err != nil {
		t.Fatalf("parse URI: %v", err)
	}

	der, _ := testCertificate(t, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "full.example"},
		DNSNames:              []string{"full.example", "www.full.example"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		URIs:                  []*url.URL{uri},
		EmailAddresses:        []string{"ops@example.test"},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		SubjectKeyId:          []byte{0xaa, 0xbb},
	})

	certs, err := parseCertificates(certPEM(der))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	info := toCertInfo(certs[0])

	if info.Subject == "" || info.Issuer == "" {
		t.Fatal("subject and issuer must be populated")
	}
	if info.SerialNumber == "" {
		t.Fatal("serial number must be populated")
	}
	if !info.IsCA || !info.BasicConstraintsValid {
		t.Fatal("CA basic constraints not mapped")
	}
	if !contains(info.DNSNames, "full.example") {
		t.Fatalf("DNS SANs = %v", info.DNSNames)
	}
	if !contains(info.IPAddresses, "127.0.0.1") {
		t.Fatalf("IP SANs = %v", info.IPAddresses)
	}
	if !contains(info.URIs, "spiffe://example.test/service") {
		t.Fatalf("URI SANs = %v", info.URIs)
	}
	if !contains(info.EmailAddresses, "ops@example.test") {
		t.Fatalf("email SANs = %v", info.EmailAddresses)
	}
	if !contains(info.KeyUsage, "digitalSignature") || !contains(info.KeyUsage, "keyEncipherment") {
		t.Fatalf("key usage = %v", info.KeyUsage)
	}
	if !contains(info.ExtKeyUsage, "serverAuth") {
		t.Fatalf("extended key usage = %v", info.ExtKeyUsage)
	}
	if info.SubjectKeyID == "" {
		t.Fatal("subject key ID must be populated")
	}
}
