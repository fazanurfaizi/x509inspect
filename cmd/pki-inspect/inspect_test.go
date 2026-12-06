package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func testCertificate(t *testing.T, template *x509.Certificate) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("geneate key: %v", err)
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

func TestParseCertificatePEM(t *testing.T) {
	der, _ := testCertificate(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "pem.example"},
	})

	certs, err := parseCertificates(certPEM(der))
	if err != nil {
		t.Fatalf("parse PEM: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("got %d certificates, want 1", len(certs))
	}
	if got := certs[0].Subject.CommonName; got != "pem.example" {
		t.Fatalf("CN = %q, want pem.example", got)
	}
}

func TestParseCertificateDER(t *testing.T) {
	der, _ := testCertificate(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "der.example"},
	})

	certs, err := parseCertificates(der)
	if err != nil {
		t.Fatalf("parse PEM: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("got %d certificates, want 1", len(certs))
	}
	if got := certs[0].Subject.CommonName; got != "der.example" {
		t.Fatalf("CN = %q, want der.example", got)
	}
}

func TestParseCertificateMultiplePEM(t *testing.T) {
	first, _ := testCertificate(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "first.example"},
	})
	second, _ := testCertificate(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "second.example"},
	})

	data := append(certPEM(first), certPEM(second)...)
	certs, err := parseCertificates(data)
	if err != nil {
		t.Fatalf("parse multiple PEM: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("got %d certificates, want 2", len(certs))
	}
	if got := certs[0].Subject.CommonName; got != "first.example" {
		t.Fatalf("first CN = %q", got)
	}
	if got := certs[1].Subject.CommonName; got != "second.example" {
		t.Fatalf("second CN = %q", got)
	}
}

func TestParseCertificatesSkipsPrivateKeyBlocks(t *testing.T) {
	der, key := testCertificate(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "mixed.example"},
	})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	data := append(keyPEM, certPEM(der)...)
	certs, err := parseCertificates(data)
	if err != nil {
		t.Fatalf("parse mixed PEM: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("got %d certificates, want 1", len(certs))
	}
}

func TestParseCertificatesRejectsEmptyInput(t *testing.T) {
	for _, data := range [][]byte{nil, {}, []byte(" \n\t\r\n")} {
		_, err := parseCertificates(data)
		if !errors.Is(err, errEmptyInput) {
			t.Fatalf("err = %v, want errEmptyInput", err)
		}
	}
}

func TestParseCertificatesRejectsNoCertificatePEM(t *testing.T) {
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not a key")})
	_, err := parseCertificates(data)
	if !errors.Is(err, errNoCertificates) {
		t.Fatalf("err = %v, want errNoCertificates", err)
	}
}

func TestParseCertificatesRejectsMalformedPEM(t *testing.T) {
	data := []byte("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n")
	_, err := parseCertificates(data)
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
}

func TestParseCertificatesRejectsMalformedDER(t *testing.T) {
	_, err := parseCertificates([]byte{0x30, 0x03, 0x01, 0x02, 0x03})
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
}

func TestParseCertificatesRejectsMalformedCertificateBlock(t *testing.T) {
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")})
	_, err := parseCertificates(data)
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if !strings.Contains(err.Error(), "parse PEM CERTIFICATE block") {
		t.Fatalf("err = %v, want PEM block context", err)
	}
}

func TestReadFileLimited(t *testing.T) {
	t.Run("accepts file at limit", func(t *testing.T) {
		path := writeTemp(t, "at-limit.bin", []byte("12345678"))
		data, err := readFileLimited(path, 8)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if string(data) != "12345678" {
			t.Fatalf("data = %q", data)
		}
	})

	t.Run("rejects file over limit", func(t *testing.T) {
		path := writeTemp(t, "over-limit.bin", []byte("123456789"))
		_, err := readFileLimited(path, 8)
		if !errors.Is(err, errInputTooLarge) {
			t.Fatalf("err = %v, want errInputTooLarge", err)
		}
	})

	t.Run("rejects missing file", func(t *testing.T) {
		_, err := readFileLimited(filepath.Join(t.TempDir(), "missing.pem"), 8)
		if err == nil {
			t.Fatal("expected an error, got nil")
		}
	})
}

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

func TestRunRequiresCert(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(nil, &stdout, &stderr)

	if code != exitUsageOrParse {
		t.Fatalf("exit = %d, want %d", code, exitUsageOrParse)
	}
	if !strings.Contains(stderr.String(), "-cert is required") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
}

func TestRunRejectsUnknownFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-bogus"}, &stdout, &stderr)

	if code != exitUsageOrParse {
		t.Fatalf("exit = %d, want %d", code, exitUsageOrParse)
	}
	if !strings.Contains(stderr.String(), "flag provided but not defined") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestRunRejectsPositionalArguments(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-cert", "x.pem", "extra"}, &stdout, &stderr)

	if code != exitUsageOrParse {
		t.Fatalf("exit = %d, want %d", code, exitUsageOrParse)
	}
	if !strings.Contains(stderr.String(), "unexpected positional arguments") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestRunMissingFile(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-cert", filepath.Join(t.TempDir(), "missing.pem")}, &stdout, &stderr)

	if code != exitUsageOrParse {
		t.Fatalf("exit = %d, want %d", code, exitUsageOrParse)
	}
	if !strings.Contains(stderr.String(), "read") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestRunMalformedFile(t *testing.T) {
	path := writeTemp(t, "garbage.pem", []byte("this is not a certificate"))
	var stdout, stderr bytes.Buffer
	code := run([]string{"-cert", path}, &stdout, &stderr)

	if code != exitUsageOrParse {
		t.Fatalf("exit = %d, want %d", code, exitUsageOrParse)
	}
	if !strings.Contains(stderr.String(), "parse") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestRunJSONOutputIsDecodable(t *testing.T) {
	der, _ := testCertificate(t, &x509.Certificate{
		Subject:  pkix.Name{CommonName: "json.example"},
		DNSNames: []string{"json.example"},
	})
	path := writeTemp(t, "leaf.pem", certPEM(der))

	var stdout, stderr bytes.Buffer
	code := run([]string{"-cert", path, "-json"}, &stdout, &stderr)

	// Stage 0 must not claim validity just because parsing succeeded.
	if code != exitUsageOrParse {
		t.Fatalf("exit = %d, want %d", code, exitUsageOrParse)
	}

	var got Result
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("decode JSON: %v\noutput: %s", err, stdout.String())
	}
	if !strings.Contains(got.Certificate.Subject, "json.example") {
		t.Fatalf("subject = %q", got.Certificate.Subject)
	}
	if got.Verification.Checked {
		t.Fatal("stage 0 must not report verification as checked")
	}
	if got.Verification.Valid {
		t.Fatal("stage 0 must not report verification as valid")
	}
	if got.ExitCode != exitUsageOrParse {
		t.Fatalf("result exit = %d, want %d", got.ExitCode, exitUsageOrParse)
	}
}

func TestRunJSONOnParseErrorIsStillJSON(t *testing.T) {
	path := writeTemp(t, "garbage.pem", []byte("not a certificate"))
	var stdout, stderr bytes.Buffer
	code := run([]string{"-cert", path, "-json"}, &stdout, &stderr)

	if code != exitUsageOrParse {
		t.Fatalf("exit = %d, want %d", code, exitUsageOrParse)
	}

	var got Result
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("decode JSON: %v\noutput: %s", err, stdout.String())
	}
	if got.Error == "" {
		t.Fatal("JSON error output must explain the failure")
	}
}

func TestRunJSONDoesNotLeakPrivateKey(t *testing.T) {
	der, key := testCertificate(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "secret.example"},
	})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	data := append(keyPEM, certPEM(der)...)
	path := writeTemp(t, "cert-and-key.pem", data)

	var stdout, stderr bytes.Buffer
	code := run([]string{"-cert", path, "-json"}, &stdout, &stderr)
	if code != exitUsageOrParse {
		t.Fatalf("exit = %d, want %d", code, exitUsageOrParse)
	}

	output := stdout.String()
	if strings.Contains(output, "PRIVATE KEY") {
		t.Fatal("JSON output leaked a private key PEM header")
	}
	if strings.Contains(output, base64.StdEncoding.EncodeToString(keyDER)) {
		t.Fatal("JSON output leaked private key bytes")
	}
	if !strings.Contains(output, "secret.example") {
		t.Fatal("certificate fields should still be present")
	}
}

func TestStage0DoesNotClaimValidity(t *testing.T) {
	der, _ := testCertificate(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "stage0.example"},
	})
	path := writeTemp(t, "leaf.pem", certPEM(der))

	res := Inspect(Options{CertPath: path})
	if res.ExitCode == exitValid {
		t.Fatal("stage 0 must not exit 0 after parsing alone")
	}
	if res.Verification.Checked || res.Verification.Valid {
		t.Fatal("stage 0 must leave verification unchecked")
	}
	if res.Error == "" {
		t.Fatal("stage 0 must explain why the exit code is non-zero")
	}
}
