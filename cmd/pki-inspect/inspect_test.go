package main

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

func TestInspectSelfSignedIsNotTrusted(t *testing.T) {
	der, _ := testCertificate(t, &x509.Certificate{
		Subject:  pkix.Name{CommonName: "selfsigned.example"},
		DNSNames: []string{"selfsigned.example"},
	})
	path := writeTemp(t, "leaf.pem", certPEM(der))

	res := Inspect(Options{CertPath: path, Host: "selfsigned.example"})
	if res.ExitCode != exitChainInvalid {
		t.Fatalf("exit = %d, want = %d", res.ExitCode, exitChainInvalid)
	}
	if !res.Verification.Checked || res.Verification.Valid {
		t.Fatal("Verification must run and must not claim validity")
	}
	if res.Error == "" {
		t.Fatal("failure must explain why the exit code is non-zero")
	}
}

func TestInspectValidChain(t *testing.T) {
	c := newTestChain(t, nil)
	leafPath, rootPath, interPath := c.writeFiles(t)

	res := Inspect(Options{
		CertPath:         leafPath,
		CAPath:           rootPath,
		IntermediatePath: interPath,
		Host:             "localhost",
		Purpose:          "server",
	})

	if res.ExitCode != exitValid {
		t.Fatalf("exit = %d (%s), want %d", res.ExitCode, res.Error, exitValid)
	}
	if !res.Verification.Checked || !res.Verification.Valid {
		t.Fatalf("verification = %v, want checked and valid", res.Verification)
	}
}

func TestInspectAcceptsEmbeddedIntermediate(t *testing.T) {
	c := newTestChain(t, nil)
	data := append(certPEM(c.leafDER), certPEM(c.interDER)...)
	leafPath := writeTemp(t, "fullchain.pem", data)
	rootPath := writeTemp(t, "root.pem", certPEM(c.rootDER))

	res := Inspect(Options{
		CertPath: leafPath,
		CAPath:   rootPath,
		Host:     "localhost",
	})

	if res.ExitCode != exitValid {
		t.Fatalf("exit = %d (%s), want %d", res.ExitCode, res.Error, exitValid)
	}
}

func TestInspectWrongHost(t *testing.T) {
	c := newTestChain(t, nil)
	leafPath, rootPath, interPath := c.writeFiles(t)

	res := Inspect(Options{
		CertPath:         leafPath,
		CAPath:           rootPath,
		IntermediatePath: interPath,
		Host:             "evil.example",
		Purpose:          "server",
	})

	if res.ExitCode != exitHostnameMismatch {
		t.Fatalf("exit = %d (%s), want %d", res.ExitCode, res.Error, exitHostnameMismatch)
	}
	if !res.Verification.Checked || res.Verification.Valid {
		t.Fatalf("verification = %v, want checked and invalid", res.Verification)
	}
}

func TestInspectExpired(t *testing.T) {
	c := newTestChain(t, func(template *x509.Certificate) {
		template.NotBefore = time.Now().Add(-2 * time.Hour)
		template.NotAfter = time.Now().Add(-time.Hour)
	})
	leafPath, rootPath, interPath := c.writeFiles(t)

	res := Inspect(Options{
		CertPath:         leafPath,
		CAPath:           rootPath,
		IntermediatePath: interPath,
		Host:             "localhost",
	})

	if res.ExitCode != exitExpired {
		t.Fatalf("exit = %d (%s), want %d", res.ExitCode, res.Error, exitExpired)
	}
}

func TestInspectNotYetValid(t *testing.T) {
	c := newTestChain(t, func(template *x509.Certificate) {
		template.NotBefore = time.Now().Add(time.Hour)
		template.NotAfter = time.Now().Add(2 * time.Hour)
	})
	leafPath, rootPath, interPath := c.writeFiles(t)

	res := Inspect(Options{
		CertPath:         leafPath,
		CAPath:           rootPath,
		IntermediatePath: interPath,
		Host:             "localhost",
	})

	if res.ExitCode != exitExpired {
		t.Fatalf("exit = %d (%s), want %d", res.ExitCode, res.Error, exitExpired)
	}
}

func TestInspectWrongEKU(t *testing.T) {
	c := newTestChain(t, func(template *x509.Certificate) {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	})
	leafPath, rootPath, interPath := c.writeFiles(t)

	res := Inspect(Options{
		CertPath:         leafPath,
		CAPath:           rootPath,
		IntermediatePath: interPath,
		Host:             "localhost",
		Purpose:          "server",
	})

	if res.ExitCode != exitChainInvalid {
		t.Fatalf("exit = %d (%s), want %d", res.ExitCode, res.Error, exitChainInvalid)
	}
}

func TestInspectMissingIntermediate(t *testing.T) {
	c := newTestChain(t, nil)
	leafPath := writeTemp(t, "leaf.pem", certPEM(c.leafDER))
	rootPath := writeTemp(t, "root.pem", certPEM(c.rootDER))

	res := Inspect(Options{
		CertPath: leafPath,
		CAPath:   rootPath,
		Host:     "localhost",
	})

	if res.ExitCode != exitChainInvalid {
		t.Fatalf("exit = %d (%s), want %d", res.ExitCode, res.Error, exitChainInvalid)
	}
}

func TestInspectWrongCA(t *testing.T) {
	c := newTestChain(t, nil)
	other := newTestChain(t, nil)
	leafPath, _, interPath := c.writeFiles(t)
	otherRootPath := writeTemp(t, "other-root.pem", certPEM(other.rootDER))

	res := Inspect(Options{
		CertPath:         leafPath,
		CAPath:           otherRootPath,
		IntermediatePath: interPath,
		Host:             "localhost",
	})

	if res.ExitCode != exitChainInvalid {
		t.Fatalf("exit = %d (%s), want %d", res.ExitCode, res.Error, exitChainInvalid)
	}
}

func TestInspectKeyMatches(t *testing.T) {
	c := newTestChain(t, nil)
	leafPath, rootPath, interPath := c.writeFiles(t)
	keyPath := writeTemp(t, "leaf.key", keyPEM(t, c.leafKey))

	res := Inspect(Options{
		CertPath:         leafPath,
		KeyPath:          keyPath,
		CAPath:           rootPath,
		IntermediatePath: interPath,
		Host:             "localhost",
	})

	if res.ExitCode != exitValid {
		t.Fatalf("exit = %d (%s), want %d", res.ExitCode, res.Error, exitValid)
	}
	if res.Key == nil || !res.Key.Matches {
		t.Fatalf("key = %v, want match", res.Key)
	}
}

func TestInspectKeyMismatch(t *testing.T) {
	c := newTestChain(t, nil)
	leafPath, rootPath, interPath := c.writeFiles(t)
	keyPath := writeTemp(t, "wrong.key", keyPEM(t, mustKey(t)))

	res := Inspect(Options{
		CertPath:         leafPath,
		KeyPath:          keyPath,
		CAPath:           rootPath,
		IntermediatePath: interPath,
		Host:             "localhost",
	})

	if res.ExitCode != exitKeyMismatch {
		t.Fatalf("exit = %d (%s), want %d", res.ExitCode, res.Error, exitKeyMismatch)
	}
	if res.Key == nil || res.Key.Matches {
		t.Fatalf("key = %v, want mismatch", res.Key)
	}
}

func TestInspectKeyMismatchBeatsValidChain(t *testing.T) {
	c := newTestChain(t, nil)
	leafPath, rootPath, interPath := c.writeFiles(t)
	keyPath := writeTemp(t, "wrong.key", keyPEM(t, mustKey(t)))

	res := Inspect(Options{
		CertPath:         leafPath,
		KeyPath:          keyPath,
		CAPath:           rootPath,
		IntermediatePath: interPath,
		Host:             "localhost",
	})

	// Chain is valid, but a key mismatch must not be hidden by it.
	if !res.Verification.Valid {
		t.Fatalf("verification = %v, want valid chain", res.Verification)
	}
	if res.ExitCode != exitKeyMismatch {
		t.Fatalf("exit = %d, want %d", res.ExitCode, exitKeyMismatch)
	}
}

func TestInspectRejectsEncryptedKey(t *testing.T) {
	c := newTestChain(t, nil)
	leafPath, rootPath, interPath := c.writeFiles(t)
	keyPath := writeTemp(t, "enc.key",
		pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("not a real key")}))

	res := Inspect(Options{
		CertPath:         leafPath,
		KeyPath:          keyPath,
		CAPath:           rootPath,
		IntermediatePath: interPath,
	})

	if res.ExitCode != exitUsageOrParse {
		t.Fatalf("exit = %d (%s), want %d", res.ExitCode, res.Error, exitUsageOrParse)
	}
	if !strings.Contains(res.Error, "encrypted") {
		t.Fatalf("error = %q, want encrypted-key explanation", res.Error)
	}
}

func TestInspectRejectsUnsupportedKey(t *testing.T) {
	c := newTestChain(t, nil)
	leafPath, rootPath, interPath := c.writeFiles(t)
	keyPath := writeTemp(t, "bad.key",
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("garbage")}))

	res := Inspect(Options{
		CertPath:         leafPath,
		KeyPath:          keyPath,
		CAPath:           rootPath,
		IntermediatePath: interPath,
	})

	if res.ExitCode != exitUsageOrParse {
		t.Fatalf("exit = %d (%s), want %d", res.ExitCode, res.Error, exitUsageOrParse)
	}
}

func TestInspectRejectsUnknownPurpose(t *testing.T) {
	c := newTestChain(t, nil)
	leafPath, _, _ := c.writeFiles(t)

	res := Inspect(Options{CertPath: leafPath, Purpose: "bogus"})
	if res.ExitCode != exitUsageOrParse {
		t.Fatalf("exit = %d (%s), want %d", res.ExitCode, res.Error, exitUsageOrParse)
	}
	if !strings.Contains(res.Error, "purpose") {
		t.Fatalf("error = %q, want purpose explanation", res.Error)
	}
}

func TestInspectAtTimeCanSeeExpiredCert(t *testing.T) {
	c := newTestChain(t, func(template *x509.Certificate) {
		template.NotBefore = time.Now().Add(-2 * time.Hour)
		template.NotAfter = time.Now().Add(-time.Hour)
	})
	leafPath, rootPath, interPath := c.writeFiles(t)

	res := Inspect(Options{
		CertPath:         leafPath,
		CAPath:           rootPath,
		IntermediatePath: interPath,
		Host:             "localhost",
		At:               time.Now().Add(-90 * time.Minute),
	})

	if res.ExitCode != exitValid {
		t.Fatalf("exit = %d (%s), want %d", res.ExitCode, res.Error, exitValid)
	}
}
