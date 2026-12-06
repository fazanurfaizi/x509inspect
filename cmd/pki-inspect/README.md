# pki-inspect

Read-only X.509 diagnostic CLI. See the repository root README for scope,
status, and exit codes.

Stage 0 supports `-cert` and `-json` only. It parses PEM/DER certificates and
prints a bounded `CertInfo`; it does not verify anything yet and exits `1`.

```bash
go run ./cmd/pki-inspect -cert leaf.pem
go run ./cmd/pki-inspect -cert leaf.der -json
```
