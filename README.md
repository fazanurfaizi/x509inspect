# x509inspect

`x509inspect` is a read-only X.509 diagnostic CLI for lab and learning use. The
binary is `pki-inspect`.

It parses certificates (PEM or DER), prints a bounded `CertInfo` view, and
checks chain, hostname, EKU, and private-key match. CRL and OCSP are not
implemented yet.

**This is lab-level tooling.** It is not a certificate authority, not a
revocation responder, not a policy engine, and not a production PKI/HSM/ISO
control. It checks the bytes you give it.

## Status

Stage 2 is implemented:

- `-cert`, `-key`, `-ca`, `-intermediate`, `-host`, `-purpose`, `-at`, `-json`;
- PEM and DER certificate parsing, with a 4 MiB input cap;
- PKCS#8/PKCS#1/SEC1 EC private-key parsing and public-key matching;
- chain, hostname, and EKU verification via `x509.Verify`;
- stable `CertInfo` / `Result` model;
- human and JSON output;
- negative tests for empty, malformed, oversized, key-bearing, wrong-host,
  expired, not-yet-valid, wrong-EKU, missing-intermediate, wrong-CA, and
  key-mismatch inputs.

Revocation (CRL/OCSP) is not implemented, so exit `5` is still unreachable.
`x509.Verify` does not check revocation.

## Build and test

```bash
go build ./cmd/pki-inspect
go test ./cmd/pki-inspect
go vet ./...
```

## Usage

```bash
go run ./cmd/pki-inspect -cert leaf.pem
go run ./cmd/pki-inspect -cert leaf.der -json
```

```bash
go run ./cmd/pki-inspect \
  -cert pki/leaf/leaf.crt \
  -key pki/leaf/leaf.key \
  -ca pki/root/root.crt \
  -intermediate pki/intermediate/int.crt \
  -host localhost

go run ./cmd/pki-inspect -cert pki/leaf/leaf.crt -ca pki/root/root.crt -json
```

## Exit codes

| Code | Meaning                    |
| ---- | -------------------------- |
| 0    | valid                      |
| 1    | usage / parse error        |
| 2    | chain invalid              |
| 3    | hostname mismatch          |
| 4    | expired / not yet valid    |
| 5    | revoked (CRL/OCSP)         |
| 6    | private key does not match |

Codes 2, 3, 4, and 6 are wired. Code 5 is reserved until CRL/OCSP exists.

## Scope limits

- No custom ASN.1/X.509 parser; everything goes through crypto/x509.
- No private key output, ever.
- No production keys or real certificates in fixtures.
- No AIA fetching, certificate transparency, or policy validation.
- No claim of live PKI validation, HSM/KMS use, or ISO compliance.
  See docs/design.md for the staged build guide and
  docs/adr/0001-scope-limits.md for the scope
  decision.
