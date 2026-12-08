package main

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"
)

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

func TestRunInvalidAtIsUsageError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-cert", "x.pem", "-at", "not-a-time"}, &stdout, &stderr)

	if code != exitUsageOrParse {
		t.Fatalf("exit = %d, want %d", code, exitUsageOrParse)
	}
	if !strings.Contains(stderr.String(), "invalid -at") {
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

	if code != exitChainInvalid {
		t.Fatalf("exit = %d, want %d", code, exitChainInvalid)
	}

	var got Result
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("decode JSON: %v\noutput: %s", err, stdout.String())
	}
	if !strings.Contains(got.Certificate.Subject, "json.example") {
		t.Fatalf("subject = %q", got.Certificate.Subject)
	}
	if !got.Verification.Checked {
		t.Fatal("verification should have run")
	}
	if got.Verification.Valid {
		t.Fatal("self-signed certificate must not verify against system roots")
	}
	if code != exitChainInvalid {
		t.Fatalf("exit = %d, want %d", code, exitChainInvalid)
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
	if code != exitChainInvalid {
		t.Fatalf("exit = %d, want %d", code, exitChainInvalid)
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

func TestRunJSONIncludesKeyAndVerification(t *testing.T) {
	c := newTestChain(t, nil)
	leafPath, rootPath, interPath := c.writeFiles(t)
	keyPath := writeTemp(t, "leaf.key", keyPEM(t, c.leafKey))

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"-cert", leafPath,
		"-key", keyPath,
		"-ca", rootPath,
		"-intermediate", interPath,
		"-host", "localhost",
		"-json",
	}, &stdout, &stderr)

	if code != exitValid {
		t.Fatalf("exit = %d (%s), want %d", code, stderr.String(), exitValid)
	}

	var got Result
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("decode JSON: %v\noutput: %s", err, stdout.String())
	}
	if got.Key == nil || !got.Key.Matches {
		t.Fatalf("key = %v, want match", got.Key)
	}
	if !got.Verification.Checked || !got.Verification.Valid {
		t.Fatalf("verification = %v", got.Verification)
	}
	if got.ExitCode != exitValid {
		t.Fatalf("result exit = %d, want %d", got.ExitCode, exitValid)
	}
}
