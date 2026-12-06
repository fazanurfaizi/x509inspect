# x509inspect

`x509inspect` is a read-only X.509 diagnostic CLI for lab and learning use. The
binary is `pki-inspect`.

It parses certificates (PEM or DER), prints a bounded `CertInfo` view, and
(eventually) checks chain, hostname, EKU, key match, CRL, and OCSP status.

**This is lab-level tooling.** It is not a certificate authority, not a
revocation responder, not a policy engine, and not a production PKI/HSM/ISO
control. It checks the bytes you give it.

## Status

Stage 0 is implemented:

- `-cert` and `-json` flags;
- PEM and DER certificate parsing, with a 4 MiB input cap;
- stable `CertInfo` / `Result` model;
- human and JSON output;
- negative tests for empty, malformed, oversized, and key-bearing inputs.

Stage 0 deliberately exits `1` after a successful parse. Parsing is not
validation. Exit `0` becomes reachable when chain/hostname/EKU verification is
implemented.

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

## Exit codes

| Code | Meaning                                           |
| ---- | ------------------------------------------------- |
| 0    | valid                                             |
| 1    | usage / parse error (also stage 0 "not verified") |
| 2    | chain invalid                                     |
| 3    | hostname mismatch                                 |
| 4    | expired / not yet valid                           |
| 5    | revoked (CRL/OCSP)                                |
| 6    | private key does not match                        |

Codes 2–6 are reserved by the contract and will be wired in later stages.

## Scope limits

- No custom ASN.1/X.509 parser; everything goes through crypto/x509.
- No private key output, ever.
- No production keys or real certificates in fixtures.
- No AIA fetching, certificate transparency, or policy validation.
- No claim of live PKI validation, HSM/KMS use, or ISO compliance.
  See docs/design.md for the staged build guide and
  docs/adr/0001-scope-limits.md for the scope
  decision.
