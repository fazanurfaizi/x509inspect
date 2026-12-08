package main

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
)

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
