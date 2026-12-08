# pki-inspect

Read-only X.509 diagnostic CLI. See the repository root README for scope,
status, and exit codes.

Stage 2 supports:

- `-cert` (PEM/DER) and `-json`;
- `-key` for private-key matching;
- `-ca`, `-intermediate`, `-host`, `-purpose`, `-at` for chain/hostname/EKU
  verification.

CRL/OCSP and exit `5` are not implemented yet. `x509.Verify` does not check
revocation.

```bash
go run ./cmd/pki-inspect -cert leaf.pem
go run ./cmd/pki-inspect -cert leaf.pem -key leaf.key -ca root.pem -host localhost
go run ./cmd/pki-inspect -cert leaf.der -json
```
