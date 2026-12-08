# Roadmap Tech Lead PKI & Digital Identity

**Target role:** Tech Lead PKI & Digital Identity.

**Basis praktik:** dua repo:

- `x509inspect` - CLI diagnostik PKI + lab fixtures (repo ini).
- `go-rest-template` - API identity service (JWT/OIDC/RBAC/mTLS).

**Durasi:** 16 minggu, 10–12 jam/minggu (160–190 jam).

**Komposisi:** 60% hands-on, 25% baca spesifikasi, 15% menulis desain/ADR/runbook

**Batas klaim.** Roadmap ini adalah latihan lab-level. Artefaknya membuktikan
pemahaman mekanisme, bukan pengalaman produksi. Tidak ada klaim production PKI,
HSM tervalidasi FIPS, ISO 27001 certification, SOC 2 attestation, atau
pengalaman operasi 24/7. Jika sebuah latihan memakai HSM/KMS/Vault, itu
simulator/dev mode kecuali dinyatakan lain.

## 0. Kontrak belajar

Roadmap ini bukan katalog istilah. Setiap modul harus menghasilkan
**artefak yang bisa ditunjukkan**:

1. **Kode/lab** yang bisa dijalankan ulang dari nol.
2. **Test negatif** yang membuktikan sistem menolak input salah,
   bukan hanya menerima input benar.
3. **ADR** (Architecture Decision Record) berisi konteks, alternatif, keputusan,
   konsekuensi.
4. **Runbook** untuk failure mode yang realistis.
5. **Catatan trade-off** dalam 5–10 baris: apa yang dikorbankan dan mengapa.

**Definition of Done per fase:** Anda bisa menjelaskan mekanisme internal tanpa
membaca catatan, mendemonstrasikan lab, menyebutkan minimal 3 edge case yang
relevan di produksi, dan mempertahankan keputusan arsitektur di depan reviewer
yang skeptis. Anda juga bisa menyebutkan apa yang **tidak** dibuktikan oleh lab
ini.

**Prerequisite check.** Roadmap ini mengasumsikan Anda sudah bisa: HTTP/TCP dasar,
Go (interface, context, error wrapping, `net/http`), Docker Compose,
Linux shell, dan dasar TLS.
Jika TLS handshake belum nyaman, ambil 1 minggu pra-fase untuk membaca RFC 8446
dan melakukan `openssl s_client -msg`.
Jangan lewati ini; semua fase berikutnya berdiri di atas trust boundary.

**Aturan lab:** jangan pernah commit private key; gunakan `.gitignore`;
gunakan container ephemeral; selalu `-sha256`;
beri label dan tanggal pada setiap key; catat setiap kegagalan di lab journal

## 1. Baseline repo dan target arsitektur

### 1.1 Repo map

| Repo               | Isi                                                                           | Dipakai untuk                                            |
| ------------------ | ----------------------------------------------------------------------------- | -------------------------------------------------------- |
| `x509inspect`      | `cmd/pki-inspect`, `docs/design.md`, `deploy/lab`, fixtures                   | Lab 1.1, 1.2, 1.4; CLI diagnostics; artefak PKI capstone |
| `go-rest-template` | Gin + `go-fx` + GORM/Postgres, `pkg/jwt`, `pkg/oidc`, middleware, RBAC models | Lab 1.3, 1.5, 3.2; API identity service                  |

`pki-inspect` bukan komponen runtime. Ia alat diagnosa read-only yang menerima
byte sertifikat/key/CRL dan melaporkan temuan. Jangan menaruhnya di request path.

### 1.2 Apa yang sudah ada

| Komponen          | Kondisi saat ini                                                                                                                                                | Implikasi                                                                                      |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| Web framework     | Gin + `go-fx` + GORM/Postgres di `go-rest-template`                                                                                                             | Fondasi API untuk lab identity; belum ada identity enforcement.                                |
| Auth lokal        | `pkg/jwt` sudah memakai `golang-jwt/v5`: RS256 allowlist, `kid`, rotasi dengan `retiresAt` + overlap, JWKS `/.well-known/jwks.json`, test hijau                 | Migrasi JWT selesai. Sisa: wiring OIDC, keputusan `jti` denylist, key source multi-replica.    |
| OIDC eksternal    | `pkg/oidc` verifier: discovery, JWKS cache, issuer/audience/alg checks; belum di-wire ke middleware                                                             | Lab 3.1/3.2 tinggal integrasi dan test end-to-end.                                             |
| RBAC              | Model `User`, `Role`, `Permission`, `RolePermission`; belum ada relasi user-role dan belum ada permission middleware                                            | AuthN ada; AuthZ belum ditegakkan. Route sensitif masih hanya butuh login.                     |
| TLS               | `ssl/setup.sh` membuat CA + leaf CN-only, tanpa SAN/EKU, valid 3650 hari, password hardcoded `1111`; server berjalan plain HTTP                                 | Jangan pakai di luar lab. Lab 1.3 harus membuat cert baru dengan SAN/EKU dan key terenkripsi.  |
| Middleware global | `Middlewares.Handle()` memanggil `Handle()` tiap middleware tetapi membuang `gin.HandlerFunc` yang dikembalikan; rate limit/CSRF/sanitize/json tidak terpasang  | Bug control-flow nyata. Login belum punya rate limit. Auth middleware per-route tetap bekerja. |
| Observability     | Zap + Sentry                                                                                                                                                    | Belum ada metrics/audit trail identitas.                                                       |
| `pki-inspect`     | Stage 0: parsing PEM/DER, `CertInfo`, JSON, test negatif; verifikasi chain/hostname/EKU/key/CRL/OCSP belum ada. Entrypoint `main.go` masih stub di working tree | Selesaikan wiring `main.go` dan perbaiki `readFileLimited` sebelum menandai stage 0 selesai.   |
| Lab               | `deploy/lab` masih comments-only                                                                                                                                | Lab 2.x/3.x belum bisa dijalankan dari nol.                                                    | --- |

### 1.3 Target arsitektur yang akan dibangun sepanjang roadmap

```text
Client / Service
      │  TLS 1.3 / mTLS
      ▼
API Gateway / Ingress
      │  OIDC / SAML / WebAuthn
      ▼
Identity Provider (Keycloak)
      │  ID token / access token
      ▼
Go API (`go-rest-template`)
      ├── AuthN middleware  → verifikasi token, principal
      ├── AuthZ middleware  → RBAC/ABAC (PDP)
      ├── Audit             → event identitas
      └── Metrics           → SLO, expiry, revocation

PKI plane (target produksi; lab memakai file/SoftHSM):
Root CA (offline, HSM)
   └── Intermediate / Issuing CA (online, HSM/Vault)
          ├── ACME / EST / SCEP  → workload certs
          ├── cert-manager       → Kubernetes certs
          └── CRL / OCSP         → revocation
Key plane:
HSM / Cloud KMS / Vault Transit  → KEK, signing, encryption

pki-inspect (`x509inspect`) - read-only diagnostic, off the request path
```

**Prinsip arsitektur yang harus Anda pertahankan:**

- Root CA offline, akses M-of-N, tidak pernah menyentuh jaringan produksi.
- Private key tidak pernah keluar dari boundary kripto (HSM/KMS/Vault).
- Setiap token punya audience, lifetime pendek, dan mekanisme revocation.
- Authorization deny-by-default; identity tidak otomatis berarti permission.
- Semua keputusan identitas menghasilkan audit event yang bisa direkonsiliasi.
- Crypto agility: algoritma dan key harus bisa diganti tanpa rewrite aplikasi.
- `pki-inspect` tidak pernah menjadi enforcement point; ia hanya membaca dan
  melaporkan.

## 2. Fase 1 - Fundamental Kriptografi Terapan & PKI Core

**Minggu 1-4. Outcome (lab-level):** Anda bisa mendesain, menerbitkan,
memvalidasi, dan me-revoke sertifikat di lab; menjelaskan kenapa chain valid di
satu client tetapi gagal di client lain; dan mengimplementasikan mTLS di Go
dengan certificate mapping yang benar.

### 2.1 Mental model

PKI adalah **distributed trust system**. Trust anchor adalah sertifikat self-signed yang didistribusikan out-of-band. Sisanya adalah **path building + policy evaluation**: apakah ada jalur dari leaf ke trust anchor yang memenuhi constraint pada waktu validasi. "Signature valid" bukan berarti "certificate valid". Validasi yang benar menjawab: _apakah key ini benar milik subject ini, untuk purpose ini, pada waktu ini, di bawah policy ini?_

### 2.2 Konsep inti yang wajib dikuasai

**Kriptografi terapan**

- **Symmetric AEAD:** AES-256-GCM, ChaCha20-Poly1305. Nonce 96-bit tidak boleh reuse; reuse = confidentiality + integrity failure.
- **Asymmetric:** RSA-2048 minimum (3072/4096 untuk CA panjang), RSA-PSS untuk signature, RSA-OAEP untuk encryption; ECDSA P-256/P-384; Ed25519 (deterministic, tidak butuh nonce acak).
- **Hash:** SHA-256/384/512, SHA-3; collision vs preimage; HMAC; KDF: HKDF untuk derive key, Argon2id/PBKDF2 untuk password, bcrypt untuk password hashing (batas 72 byte).
- **Randomness:** `crypto/rand`, bukan `math/rand`; IV/salt unik; jangan reuse key tanpa domain separation.
- **Encoding:** PEM vs DER, base64url vs base64, ASN.1; kesalahan encoding sering terlihat seperti kesalahan kripto.

**X.509 v3 anatomy**

- **TBSCertificate:** version, serialNumber (positif, unik per CA, ≤20 octet), signature algorithm, issuer, validity (UTCTime/GeneralizedTime), subject, subjectPublicKeyInfo, extensions.
- **Critical vs non-critical extension:** verifier wajib menolak unknown critical extension.
- **basicConstraints:** `CA:TRUE` + `pathLenConstraint`; leaf `CA:FALSE`.
- **keyUsage:** CA butuh `keyCertSign,cRLSign`; leaf butuh `digitalSignature` (ECDSA/Ed25519) atau `digitalSignature,keyEncipherment` (RSA).
- **extendedKeyUsage:** `serverAuth`, `clientAuth`, `codeSigning`, `emailProtection`.
- **subjectAltName:** DNS/IP/URI/email. CN sudah deprecated untuk hostname verification; Go 1.15+ mengabaikan CN.
- **nameConstraints:** permitted/excluded subtree; penting untuk delegated CA.
- **CRLDistributionPoints, authorityInfoAccess:** lokasi CRL dan OCSP/caIssuers.
- **subjectKeyIdentifier / authorityKeyIdentifier:** chaining dan key identification.
- **certificatePolicies, policyConstraints:** policy processing; sering diabaikan implementasi.
- **CT SCT:** untuk public TLS, bukan internal PKI.

**CSR dan enrollment**

- PKCS#10: subject, public key, attributes, signature; signature membuktikan possession of private key.
- CSR bukan trust; CA tetap harus memverifikasi identity dan constraint.
- SAN biasanya dikirim via `extensionRequest`; jangan hanya mengandalkan CN.
- Enrollment protocol: manual, ACME, EST, SCEP, CMP.

**CA hierarchy dan path validation**

- Root offline → intermediate → issuing CA → leaf; cross-signing untuk transisi.
- Trust anchor, path building, name chaining, signature verification, validity, basic constraints, key usage, EKU, name constraints, policy, revocation.
- RFC 5280 §6.1: path validation algorithm; pahami urutan dan kenapa implementasi berbeda.
- `pathLenConstraint`: jumlah intermediate CA di bawahnya; sering salah dipahami.
- Cross-sign: sertifikat yang sama dapat punya dua chain; client memilih path yang tersedia.

**Revocation**

- CRL: full, delta, partitioned; CRLDP; ukuran dan freshness.
- OCSP: request/response, nonce, stapling, must-staple; privacy dan latency.
- **Soft-fail vs hard-fail:** browser umumnya soft-fail; ini alasan short-lived certs dan CRLite.
- CA/B Forum mengarah ke CRL + short-lived certs; OCSP makin ditinggalkan (Let's Encrypt menghentikan OCSP pada 2025).
- Revocation bukan jaminan real-time; rencanakan blast radius.

**mTLS**

- TLS 1.3 handshake: ClientHello → ServerHello → Certificate → CertificateVerify → Finished; client cert diminta via CertificateRequest.
- Client certificate authentication; SNI/ALPN; session resumption; post-handshake auth.
- Revocation gap: Go tidak melakukan CRL/OCSP check di handshake; `RequireAndVerifyClientCert` hanya verifikasi chain.
- Certificate mapping: gunakan SAN URI/DNS/email, bukan CN; SPIFFE untuk workload identity.
- TLS termination vs passthrough; jangan menganggap mTLS = authorization.

**JOSE/JWT**

- JWS compact vs JWE; `alg`, `kid`, `typ`, `cty`; `alg:none`; alg confusion; JWKS; key rotation.
- Claims: `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `azp`, `scope`.
- JWT adalah bearer token kecuali di-bind (DPoP/mTLS-bound).

### 2.3 Hands-on lab

#### Lab 1.0 - Crypto primitives yang sering disalahgunakan

Tulis program Go kecil (bisa `cmd/crypto-lab`) untuk membuktikan:

- **AES-GCM nonce reuse:** enkripsi dua plaintext **berbeda** dengan key+nonce
  yang sama; XOR kedua ciphertext → XOR kedua plaintext. Jika salah satu
  plaintext diketahui, plaintext lain terbaca. Alternatif: enkripsi plaintext
  yang diketahui untuk memulihkan keystream, lalu dekripsi ciphertext lain
  dengan nonce yang sama. Tunjukkan mengapa nonce reuse menghancurkan
  confidentiality **dan** authenticity (GCM forgery).
- **RSA signature:** sign dengan PKCS#1 v1.5 dan RSA-PSS; bandingkan; jelaskan kapan PSS wajib dan mengapa verifier harus memilih scheme yang benar.
- **HKDF domain separation:** derive dua key dari master yang sama dengan `info` berbeda; buktikan key tidak saling interchangeable.
- **bcrypt:** hash password, ubah satu bit, verify; ukur cost dan jelaskan batas 72 byte.

**Acceptance criteria:** demo nonce reuse berhasil (XOR dua plaintext berbeda,
bukan dua ciphertext identik); test PSS; HKDF domain separation; catatan 5 baris
tentang konsekuensi jika salah pakai.

#### Lab 1.1 - CA hierarchy yang benar dengan OpenSSL

Buat root → intermediate → leaf, dengan extension eksplisit.

```bash
mkdir -p pki/{root,intermediate,leaf} && cd pki

# Root CA (offline; di produksi di HSM)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 \
  -aes-256-cbc -out root/root.key
openssl req -new -x509 -sha256 -days 3650 -key root/root.key -out root/root.crt \
  -subj "/C=ID/O=Acme/CN=Acme Root CA R1" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"

# Intermediate CA
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
  -aes-256-cbc -out intermediate/int.key
openssl req -new -sha256 -key intermediate/int.key \
  -out intermediate/int.csr -subj "/C=ID/O=Acme/CN=Acme Issuing CA R1"

cat > intermediate/int.ext <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF

openssl x509 -req -sha256 -days 1825 -in intermediate/int.csr \
  -CA root/root.crt -CAkey root/root.key -CAcreateserial \
  -extfile intermediate/int.ext -out intermediate/int.crt

# Leaf (ECDSA P-256, 90 hari)
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -out leaf/leaf.key
openssl req -new -sha256 -key leaf/leaf.key -out leaf/leaf.csr \
  -subj "/CN=localhost"

cat > leaf/leaf.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

openssl x509 -req -sha256 -days 90 -in leaf/leaf.csr \
  -CA intermediate/int.crt -CAkey intermediate/int.key -CAcreateserial \
  -extfile leaf/leaf.ext -out leaf/leaf.crt

# Verifikasi
openssl verify -CAfile root/root.crt -untrusted intermediate/int.crt leaf/leaf.crt
openssl verify -CAfile root/root.crt -untrusted intermediate/int.crt \
  -purpose sslserver leaf/leaf.crt
openssl x509 -in leaf/leaf.crt -noout -text
```

**Acceptance criteria:**

- `openssl verify` dan `-purpose sslserver` OK.
- Leaf punya SAN, EKU, keyUsage, basicConstraints `CA:FALSE`.
- Leaf validity ≤90 hari; serial unik; private key terenkripsi.
- Uji negatif: hapus SAN → verifikasi hostname gagal; ubah EKU → `-purpose sslserver` gagal; gunakan leaf sebagai CA → path validation gagal.

#### Lab 1.2 — `pki-inspect` di repo `x509inspect`

Bangun CLI read-only secara bertahap. Kontrak lengkap ada di
[`docs/design.md`](design.md). Jangan menambah flag yang belum diimplementasikan;
flag yang diabaikan diam-diam lebih berbahaya daripada flag yang belum ada.

Tahapan:

1. **Stage 0 — parse + report.** `-cert` (PEM/DER), `-json`, `CertInfo`, batas
   ukuran file, test negatif. Parsing bukan validasi: stage ini tidak boleh exit `0`.
2. **Stage 1 — key match.** `-key`; dukung PKCS#8/PKCS#1/EC; bandingkan
   `x509.MarshalPKIXPublicKey`; exit `6` jika tidak cocok.
3. **Stage 2 — chain/hostname/EKU.** `-ca`, `-intermediate`, `-host`,
   `-purpose`, `-at`; gunakan `leaf.Verify(x509.VerifyOptions{...})`.
4. **Stage 3 — CRL.** `-crl`; `x509.ParseRevocationList`; verifikasi signature
   dengan `CheckSignatureFrom(issuer)`; bedakan stale, invalid, dan not-revoked.
5. **Stage 4 — OCSP.** `-ocsp`; `golang.org/x/crypto/ocsp`; timeout, size cap,
   verifikasi signature response.
6. **Stage 5 — output + exit code.** Stabilkan JSON dan urutan prioritas temuan.
7. **Stage 6 — fixtures + tests.** Root, intermediate, leaf valid, expired,
   not-yet-valid, wrong host, wrong EKU, wrong CA, key mismatch, revoked, stale
   CRL, invalid CRL signature.

Contoh pemakaian setelah stage 2:

```bash
# Key terenkripsi: dekripsi ke file sementara dulu, jangan log passphrase.
openssl pkey -in pki/leaf/leaf.key -out /tmp/leaf.key -passin pass:...

go run ./cmd/pki-inspect \
  -cert pki/leaf/leaf.crt \
  -key /tmp/leaf.key \
  -ca pki/root/root.crt \
  -intermediate pki/intermediate/int.crt \
  -host localhost
```

Exit code contract (jangan renumber):

| Code | Meaning                                       |
| ---- | --------------------------------------------- |
| 0    | valid                                         |
| 1    | usage / parse error                           |
| 2    | chain invalid (termasuk missing intermediate) |
| 3    | hostname mismatch                             |
| 4    | expired / not yet valid                       |
| 5    | revoked (CRL/OCSP)                            |
| 6    | private key tidak cocok                       |

**Yang harus Anda temukan sendiri:** `x509.Verify` **tidak** mengecek revocation;
Go tidak punya OCSP client di stdlib. Ini bukan bug Go, ini desain. Dokumentasikan
konsekuensinya dan jangan mengubah "unknown" menjadi "good".

**Acceptance criteria:** setiap stage punya minimal satu test negatif; exit code
sesuai kontrak; output JSON bisa di-decode; tidak ada private key di output/log;
file oversized ditolak; CRL/OCSP yang signature-nya invalid tidak pernah
dilaporkan sebagai "not revoked".

#### Lab 1.3 — TLS 1.3 + mTLS di `go-rest-template`

Ganti `router.Run` dengan `http.Server`:

```go
srv := &http.Server{
 Addr:    ":8443",
 Handler: engine,
 TLSConfig: &tls.Config{
  MinVersion:       tls.VersionTLS13,
  ClientAuth:       tls.RequireAndVerifyClientCert,
  ClientCAs:        clientCAPool,
  CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
 },
}
log.Fatal(srv.ListenAndServeTLS("pki/leaf/leaf.crt", "pki/leaf/leaf.key"))
```

Handshake TLS 1.3 (ringkas): `ClientHello → ServerHello → EncryptedExtensions →
CertificateRequest → Certificate → CertificateVerify → Finished`; client membalas
`Certificate → CertificateVerify → Finished`. Client cert diminta lewat
`CertificateRequest`.

Tambahkan middleware yang mengambil `r.TLS.PeerCertificates[0]`, memetakan SAN
URI/DNS ke `Principal`, dan menolak jika SAN tidak dikenal. Jangan memakai CN.

Uji:

```bash
# Dengan client cert
curl --cert pki/leaf/leaf.crt --key pki/leaf/leaf.key \
  --cacert pki/root/root.crt https://localhost:8443/health-check

# Tanpa client cert → handshake harus gagal
curl --cacert pki/root/root.crt https://localhost:8443/health-check

# Debug handshake
openssl s_client -connect localhost:8443 -CAfile pki/root/root.crt \
  -cert pki/leaf/leaf.crt -key pki/leaf/leaf.key -tls1_3 -servername localhost
```

**Acceptance criteria:** tanpa cert gagal; cert valid 200; **expired/not-yet-valid
ditolak di handshake** karena Go memverifikasi validity; **revoked tidak dicek
oleh handshake** dan harus ditolak di application layer dengan CRL/OCSP; TLS 1.2
ditolak; SAN mapping benar; tidak ada private key di log. Ini yang disebut
"revocation gap": `RequireAndVerifyClientCert` hanya memverifikasi chain, bukan
revocation.

#### Lab 1.4 - CRL vs OCSP

Gunakan `openssl ca` (butuh database `index.txt`) atau `step-ca`. Yang penting Anda melihat perbedaan operasional:

```bash
# CRL (contoh dengan openssl ca)
openssl ca -config openssl.cnf -gencrl -out crl.pem
openssl crl -in crl.pem -noout -text

# OCSP responder
openssl ocsp -index index.txt -port 8888 \
  -rsigner ocsp.crt -rkey ocsp.key -CA intermediate/int.crt -text

# Query OCSP
openssl ocsp -issuer intermediate/int.crt -cert leaf/leaf.crt \
  -url http://localhost:8888 -resp_text
```

Di Go: parse CRL, cek serial; buat OCSP request, POST, parse response. Ukur latency dan ukuran response. Uji skenario OCSP down: apakah aplikasi fail-open atau fail-closed?

**Acceptance criteria:** revoked serial muncul di CRL; OCSP mengembalikan `revoked`; ada keputusan tertulis tentang soft-fail/hard-fail; ada metrik `cert_revocation_check_failures_total`.

#### Lab 1.5 — JWT/JWKS hardening (status: sebagian besar selesai)

`pkg/jwt` sudah memakai `github.com/golang-jwt/jwt/v5` dan mengimplementasikan:

- RS256 allowlist; `alg:none`/HS256 ditolak sebelum key lookup;
- `kid` wajib dan dipakai untuk key selection;
- rotasi key dengan `retiresAt` + overlap, purge saat rotasi, `Retire` untuk
  kompromi;
- JWKS `/.well-known/jwks.json`: hanya field publik, sorted by `kid`, key
  kedaluwarsa difilter;
- test negatif untuk alg confusion, expired, wrong `aud`/`iss`, unknown `kid`,
  clock skew, dan private field leak.

Sisa pekerjaan:

- wire `pkg/oidc` ke middleware/route yang membutuhkan external IdP; saat ini
  verifier standalone dan belum dipakai;
- putuskan apakah `jti` denylist diperlukan untuk access token 15 menit; kalau
  ya, pakai Redis dengan TTL = sisa umur token, dan dokumentasikan biaya
  state-nya;
- pastikan multi-replica memakai key source bersama atau JWKS aggregate;
- tambahkan test end-to-end: token dari `pkg/jwt` ditolak oleh verifier OIDC
  (issuer/audience berbeda) dan sebaliknya.

**Acceptance criteria:** semua test negatif tetap hijau; tidak ada panic saat alg
non-RSA; rotasi key tanpa restart; token lama valid selama overlap; OIDC
verifier tidak bisa dipakai untuk token lokal dan sebaliknya.

### 2.4 Pertanyaan jebakan interview

**Q1. Root CA private key Anda compromised. Apa yang Anda lakukan dalam 60 menit pertama?**

- **Yang dinilai:** apakah Anda membedakan root vs intermediate, dan apakah Anda tahu CRL tidak bisa me-revoke trust anchor.
- **Jawaban yang diharapkan:** aktifkan incident response; isolasi HSM/CA; hentikan issuance; kumpulkan evidence; tentukan scope (root atau intermediate); root compromise berarti **trust anchor replacement**, bukan sekadar CRL. Distribusikan root baru via trust store/OS update/MDM, cross-sign jika memungkinkan, re-issue seluruh leaf, pertahankan chain lama selama migration window, koordinasi dengan vendor/client yang melakukan pinning, notifikasi regulator/konsumen sesuai kewajiban, postmortem dan perubahan kontrol.
- **Red flag:** "revoke root via CRL" tanpa memahami bahwa client yang sudah trust root lama tetap mempercayainya.

**Q2. Sertifikat valid di browser, tetapi service Go menolaknya. Kenapa?**

- **Yang dinilai:** debugging sistematis, bukan menebak.
- **Jawaban yang diharapkan:** cek SAN vs CN; EKU; chain lengkap (intermediate dikirim?); trust store (system pool vs custom `CertPool`); name constraints; waktu/clock skew; SNI; TLS version; root yang berbeda; cert ditandatangani algoritma yang tidak didukung; hostname mismatch. Gunakan `openssl s_client -showcerts`, `openssl verify -CAfile -untrusted`, dan log `x509.Verify` error.
- **Red flag:** langsung menyarankan `InsecureSkipVerify`.

**Q3. CRL Anda 200 MB dan OCSP latency 2 detik. Bagaimana Anda mendesain revocation?**

- **Yang dinilai:** pemahaman skala, availability, privacy, dan trade-off.
- **Jawaban yang diharapkan:** short-lived certs sebagai kontrol utama; partitioned/delta CRL; OCSP stapling; soft-fail dengan monitoring; CRLite/filter untuk browser; cache dan CDN; metrik freshness; jangan blocking OCSP di request path; untuk mTLS, pertimbangkan revocation check asynchronous + short TTL.
- **Red flag:** "hard-fail semua" tanpa memikirkan availability; atau "tidak perlu revocation" tanpa alasan.

**Q4. Apakah mTLS cukup untuk zero trust?**

- **Yang dinilai:** apakah Anda memahami perbedaan connection auth dan request auth.
- **Jawaban yang diharapkan:** tidak. mTLS mengautentikasi workload pada level koneksi, bukan user/request; cert bisa dicuri; tidak ada authorization per resource; butuh identity binding (SPIFFE), short-lived certs, token binding (DPoP/mTLS-bound), policy per request, audit, dan least privilege. mTLS adalah satu control, bukan program zero trust.
- **Red flag:** menyamakan "ada cert" dengan "authorized".

**Q5. RSA 2048 vs ECDSA P-256 vs Ed25519 untuk CA dan leaf?**

- **Yang dinilai:** trade-off kompatibilitas, HSM/FIPS, performa, dan crypto agility.
- **Jawaban yang diharapkan:** RSA paling kompatibel dan didukung HSM lama, tapi signature besar dan lebih lambat; ECDSA efisien dan umum di HSM modern, tapi butuh dukungan client; Ed25519 cepat dan deterministik, tetapi dukungan HSM/FIPS bervariasi (FIPS 186-5 mengakui EdDSA, namun modul tervalidasi belum tentu). Root bisa RSA/ECDSA panjang, leaf ECDSA untuk agility; siapkan algoritma abstractions dan rencana PQC.
- **Red flag:** memilih berdasarkan benchmark laptop tanpa mempertimbangkan HSM dan client compatibility.

**Q6. "Sertifikat internal kami masih SHA-1, tapi kan internal."**

- **Yang dinilai:** apakah Anda bisa menolak dengan alasan teknis dan risiko.
- **Jawaban yang diharapkan:** SHA-1 sudah collision-broken (SHAttered, chosen-prefix); internal tidak menghilangkan risiko karena attacker bisa memalsukan sertifikat jika bisa memilih input; migrasi ke SHA-256, inventory, dual-run, dan crypto agility. Bedakan SHA-1 untuk signature cert vs HMAC-SHA1 yang masih dipakai di legacy protocol.
- **Red flag:** membenarkan SHA-1 karena "tidak public".

---

## 3. Fase 2 - Key Management, HSM & Otomatisasi CLM

**Minggu 5–8. Outcome:** Anda bisa merancang key hierarchy, mengintegrasikan aplikasi Go ke HSM/KMS/Vault, mengotomatisasi issuance/renewal/revocation, dan menjelaskan failure mode HSM.

### 3.1 Mental model

Key adalah **root of all trust**. HSM bukan magic box; ia adalah **controlled execution boundary** dengan key store, policy, dan audit. Masalah tersulit bukan generate key, tetapi **lifecycle**: siapa boleh memakai key, sampai kapan, bagaimana rotasi, bagaimana jika HSM mati, dan bagaimana membuktikan semuanya saat audit. Desain untuk compromise dan outage, bukan hanya happy path.

### 3.2 Konsep inti

**Key hierarchy dan envelope encryption**

- Root key → KEK → DEK; key wrapping (AES-KWP, RFC 5649); jangan encrypt data langsung dengan KEK.
- Key states: pre-active, active, suspended, deactivated, compromised, destroyed.
- Crypto period; rotation; rewrap; dual-read; key versioning.
- Key ceremony: M-of-N, dual control, split knowledge, tamper-evident bag, witness, recording, offline root.
- Key escrow/recovery: hati-hati; escrow menambah attack surface; hanya jika regulated.

**HSM**

- FIPS 140-3 Level 1–4; level 3 physical tamper; level 4 response.
- Roles: Security Officer vs User; partitioning; M-of-N.
- PKCS#11: slot, token, session, login, object (`CKO_*`), attribute (`CKA_*`), mechanism.
- Non-exportable key: `CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`, `CKA_TOKEN=true`.
- HA group, load balancing, firmware, backup, RMA, latency, throughput.
- Vendor: Thales Luna, Entrust nShield, Utimaco, AWS CloudHSM, Azure Managed HSM, GCP Cloud HSM.

**KMIP**

- OASIS standard; profiles; operations: Create, Register, Activate, Get, Locate, Encrypt, Decrypt, Sign.
- TTLV encoding; TLS mutual auth; cocok untuk storage/backup/legacy; interoperabilitas lebih baik dari PKCS#11 untuk beberapa vendor.
- Trade-off: KMIP lebih tinggi latency dan kompleksitas; PKCS#11 lebih dekat ke aplikasi.

**Vault**

- Seal/unseal; Shamir; auto-unseal dengan cloud KMS; HA/raft; namespaces.
- Auth methods; policies; audit devices; token lifecycle; response wrapping.
- Transit: encryption as a service; key rotation; convergent encryption caveats (deterministic leakage).
- PKI secrets engine: root/intermediate, role, TTL, `no_store`, CRL/OCSP, allowed domains.
- Jangan pakai dev server di produksi; dev mode menyimpan key di memori dan terbuka.

**Cloud KMS**

- AWS KMS, GCP KMS, Azure Key Vault/Managed HSM; key hierarchy; BYOK/HYOK; EKM.
- Quota, latency, multi-region, audit, cost per operation; envelope encryption di aplikasi.
- Jangan panggil KMS per request data; cache DEK dengan aman atau gunakan local encryption dengan KEK dari KMS.

**ACME dan enrollment**

- RFC 8555: account key, order, authorization, challenge, JWS, nonce, finalize, certificate.
- Challenge: HTTP-01, DNS-01, TLS-ALPN-01; DNS-01 untuk wildcard dan air-gapped DNS internal.
- EAB (External Account Binding) untuk private CA; CAA (RFC 8659); ARI untuk renewal.
- Rate limit, CT logging (public), dan validasi domain.
- EST (RFC 7030), SCEP, CMP (RFC 4210) untuk device legacy.

**CLM (Certificate Lifecycle Management)**

- Inventory/discovery; issuance; deployment; renewal; revocation; reporting.
- Ownership, SLA, expiry budget, drift detection, exception process.
- Tools: cert-manager, step-ca, Vault PKI, Venafi, Keyfactor, EJBCA, Dogtag.
- Automation harus idempotent, observable, dan punya rollback.

### 3.3 Hands-on lab

#### Lab 2.1 - SoftHSM2 + PKCS#11 di Go

```bash
sudo apt install softhsm2 opensc
softhsm2-util --init-token --free --label lab \
  --so-pin 0000 --pin 1234
softhsm2-util --show-slots
```

Go dengan `github.com/ThalesGroup/crypto11`:

```go
lib := "/usr/lib/softhsm/libsofthsm2.so"
// Di Debian/Ubuntu multiarch, path bisa berbeda:
// find /usr -name 'libsofthsm2.so' 2>/dev/null
cfg := &crypto11.Config{
 Path:       lib,
 TokenLabel: "lab",
 Pin:        "1234",
}
ctx, err := crypto11.Configure(cfg)
key, err := ctx.GenerateRSAKeyPair(2048)
// key implements crypto.Signer; buat CSR dan sign
```

Catatan: PIN 1234/0000 hanya untuk lab. Jangan pernah log PIN atau
menaruhnya di repo. Pastikan CKA_SENSITIVE=true, CKA_EXTRACTABLE=false,
CKA_TOKEN=true, dan uji bahwa export key harus gagal.

**Acceptance criteria:** key non-exportable; percobaan export gagal; sign/verify benar; token persist setelah restart; benchmark sign/detik; log tidak membocorkan PIN.

#### Lab 2.1b - KMIP protocol observation

Gunakan `github.com/ovh/kmip-go` (atau vendor simulator) untuk:

- Encode `Create` request untuk AES-256 key; inspect TTLV hexdump dan field `ObjectType`, `TemplateAttribute`, `CryptographicUsageMask`.
- Jika ada KMIP server (Thales simulator/PyKMIP/vendor lab), lakukan `Create → Activate → Get → Destroy`; jika tidak, gunakan mock transport dan validasi encoding/decoding.
- Bandingkan dengan PKCS#11: object handle vs UUID, session vs TLS, mechanism vs attribute.

**Acceptance criteria:** request/response TTLV bisa di-decode; alur operasi terdokumentasi; Anda bisa menjelaskan kapan memilih KMIP vs PKCS#11.

#### Lab 2.2 - Vault PKI + Transit

```bash
vault server -dev
export VAULT_ADDR=http://127.0.0.1:8200

vault secrets enable pki
vault secrets tune -max-lease-ttl=87600h pki
vault write pki/root/generate/internal \
  common_name="Acme Root" ttl=87600h key_bits=4096
vault write pki/config/urls \
  issuing_certificates="http://127.0.0.1:8200/v1/pki/ca" \
  crl_distribution_points="http://127.0.0.1:8200/v1/pki/crl"
vault write pki/roles/web allowed_domains=localhost \
  allow_subdomains=true max_ttl=72h no_store=true
vault write pki/issue/web common_name=localhost ttl=24h

vault secrets enable transit
vault write -f transit/keys/app type=aes256-gcm96
vault write transit/encrypt/app plaintext=$(printf '%s' 'secret' | base64)
vault write -f transit/keys/app/rotate

vault audit enable file file_path=/tmp/vault-audit.log
```

**Acceptance criteria:** cert issued dengan TTL; revoke muncul di CRL; `no_store`;
policy least privilege; audit log aktif. Lab memakai dev mode; desain auto-unseal
produksi (KMS/HSM, recovery keys, HA) didokumentasikan terpisah dan tidak
diklaim sudah diuji.

#### Lab 2.3 - step-ca + ACME

```bash
step ca init --name "Acme Internal" --dns localhost \
  --address :9000 --provisioner admin
step ca provisioner add acme --type ACME
step ca certificate localhost localhost.crt localhost.key \
  --ca-url https://localhost:9000 --root root_ca.crt
```

ACME client (lego/certbot) dengan directory
`https://localhost:9000/acme/acme/directory`; uji DNS-01 internal, EAB, renewal,
revoke. Jika provisioner ACME diberi nama lain, sesuaikan path
`/acme/<nama-provisioner>/directory`.

**Acceptance criteria:** order ACME selesai; chain dipercaya; renewal otomatis; revoke bekerja; CAA policy didokumentasikan.

#### Lab 2.4 - cert-manager di kind/k3s

Install cert-manager; buat `ClusterIssuer` (ACME atau CA), `Certificate`, lalu uji renewal dan failure injection: DNS salah, rate limit, webhook down, secret tidak ter-update. Tambahkan `trust-manager` untuk distribusi trust bundle.

**Acceptance criteria:** cert auto-renew; alert saat gagal; bundle terdistribusi; tidak ada manual secret copy.

#### Lab 2.5 - Certificate inventory + expiry monitor di Go

Bangun scanner yang:

- Membaca file/directory/Kubernetes Secret.
- Parse certificate; dedupe berdasarkan SKI/serial.
- Menghitung expiry bucket (7/30/60/90 hari).
- Menyimpan owner/service metadata.
- Mengekspos Prometheus metrics: `cert_expiry_timestamp_seconds`, `cert_revoked`, `cert_parse_errors_total`.
- Menjalankan renewal job idempotent dengan dry-run.

**Acceptance criteria:** inventory JSON; metrics; alert; dry-run; renewal idempotent; rollback.

### 3.4 Pertanyaan jebakan interview

**Q1. HSM Anda harus sign 10.000 TPS. Apa arsitekturnya?**

- **Yang dinilai:** memahami HSM sebagai bottleneck dan cara scale tanpa mengekstrak key.
- **Jawaban yang diharapkan:** ukur dulu (RSA vs ECDSA, mechanism, key size); scale-out HSM cluster/partition; signing service terpisah dengan connection pool; batching/async; pilih ECDSA untuk throughput; cache hasil yang aman jika protokol memungkinkan; hindari signing di request path; monitor latency/queue; jangan export key. Jika throughput tidak cukup, pertimbangkan arsitektur key per shard atau vendor HSM yang lebih tinggi, bukan melemahkan kontrol.
- **Red flag:** "copy private key ke server agar cepat".

**Q2. Vault sealed setelah reboot dan produksi down. Bagaimana desainnya?**

- **Yang dinilai:** availability dan dependency management.
- **Jawaban yang diharapkan:** auto-unseal dengan cloud KMS/HSM; recovery keys di offline safe; HA raft; health check seal status; alert; runbook; break-glass; uji DR; jangan bergantung pada satu KMS region; dokumentasikan urutan recovery.
- **Red flag:** menyimpan unseal key di file yang sama dengan Vault.

**Q3. ACME untuk environment air-gapped. Bisa?**

- **Yang dinilai:** pemahaman ACME dan constraints.
- **Jawaban yang diharapkan:** ya, dengan internal ACME server (step-ca) dan DNS-01 internal; EAB; trust root didistribusikan via config management; tidak ada public CT; untuk device legacy gunakan EST/SCEP; root tetap offline; renewal window dan monitoring.
- **Red flag:** mengira ACME harus Let's Encrypt/public internet.

**Q4. Kenapa tidak pakai cert-manager saja?**

- **Yang dinilai:** scope dan governance.
- **Jawaban yang diharapkan:** cert-manager bagus untuk Kubernetes, tetapi tidak mengelola VM, network device, mainframe, atau aplikasi non-K8s; governance CA, HSM integration, approval workflow, inventory multi-cloud, dan audit biasanya butuh CLM/CA tersendiri. cert-manager bisa menjadi salah satu issuance channel, bukan seluruh PKI.
- **Red flag:** menganggap satu tool menyelesaikan seluruh lifecycle.

**Q5. KMIP vs PKCS#11 vs cloud KMS?**

- **Yang dinilai:** trade-off interoperabilitas, latency, dan lock-in.
- **Jawaban yang diharapkan:** PKCS#11 dekat ke aplikasi, cocok untuk signing/decrypt dengan HSM; KMIP standar untuk interoperabilitas dan storage/backup, tetapi lebih kompleks; cloud KMS mudah, elastis, tapi lock-in, latency, dan biaya per operasi. Pilih berdasarkan workload, compliance, dan portability; abstraksi di aplikasi.
- **Red flag:** memilih berdasarkan popularitas tanpa mengukur.

**Q6. Rotasi intermediate CA tanpa downtime?**

- **Yang dinilai:** pemahaman chain, trust bundle, dan migration.
- **Jawaban yang diharapkan:** cross-sign intermediate baru dengan root lama dan root baru; distribusikan dual trust bundle; overlap minimal selama max leaf lifetime; issue leaf baru dari intermediate baru; pertahankan CRL/OCSP untuk keduanya; monitor client yang masih memakai chain lama; rollback plan; jangan revoke intermediate lama sebelum migration selesai.
- **Red flag:** langsung revoke intermediate lama.

**Q7. Klien minta "FIPS compliant". Apa yang Anda jawab?**

- **Yang dinilai:** presisi klaim compliance.
- **Jawaban yang diharapkan:** FIPS 140-3 adalah validasi modul, bukan properti aplikasi. Tunjukkan modul, level, dan nomor sertifikat CMVP; jelaskan algoritma yang diizinkan, manajemen key, dan operational controls. FIPS 140-2 sudah legacy; gunakan 140-3 untuk pengadaan baru. Jangan klaim "aplikasi FIPS" hanya karena memakai OpenSSL.
- **Red flag:** "kami pakai AES-256, jadi FIPS."

---

## 4. Fase 3 - Digital Identity, Protokol Autentikasi & Enterprise IAM/CIAM

**Minggu 9–12. Outcome:** Anda bisa mendesain alur autentikasi/federasi, mengintegrasikan OIDC/SAML/WebAuthn ke layanan Go, menegakkan RBAC/ABAC, dan memilih produk IAM/CIAM dengan alasan.

### 4.1 Mental model

**Authentication** menetapkan siapa principal. **Authorization** memutuskan aksi pada resource. **Federation** meng-outsource authentication ke IdP, tetapi authorization tetap milik aplikasi. Token adalah **capability** dengan audience dan lifetime; bearer token tanpa binding adalah risiko. Setiap protokol punya threat model sendiri; jangan mencampur "login berhasil" dengan "berhak melakukan aksi".

### 4.2 Konsep inti

**Identity lifecycle**

- Proofing, enrollment, credential binding, authentication, authorization, session, deprovisioning.
- NIST SP 800-63 IAL/AAL/FAL; AAL2 untuk MFA, AAL3 untuk hardware-bound.
- Account recovery adalah attack surface terbesar; desain dengan bukti dan rate limit.

**OAuth 2.0**

- Roles: resource owner, client, authorization server, resource server.
- Grants: authorization code + PKCE (default), client credentials (service), device code, refresh; implicit dan ROPC deprecated.
- Scopes, audience, token types; bearer token; introspection (RFC 7662); revocation (RFC 7009).
- PAR (RFC 9126), RAR (RFC 9396), JAR/JARM (RFC 9101), token exchange (RFC 8693).
- DPoP (RFC 9449), mTLS-bound tokens (RFC 8705), OAuth 2.0 Security BCP (RFC 9700).
- Redirect URI exact match; state; PKCE; mix-up defense (`iss` parameter, RFC 9207).

**OpenID Connect**

- ID token: JWT dengan `iss`, `sub`, `aud`, `exp`, `iat`, `nonce`, `azp`, `at_hash`, `c_hash`.
- Discovery, JWKS, UserInfo; front-channel/back-channel logout.
- Validasi: signature, `iss`, `aud`, `exp`, `nonce`, `azp`, alg allowlist, clock skew.
- Jangan pakai ID token untuk call API; gunakan access token dengan audience yang benar.

**SAML 2.0**

- Assertion, protocol, bindings (Redirect, POST, Artifact), profiles (Web Browser SSO, SLO).
- Metadata; signing/encryption; NameID; AudienceRestriction; InResponseTo; NotOnOrAfter; clock skew.
- Serangan: XML Signature Wrapping (XSW), XXE, assertion replay, open redirect, signature stripping.
- SAML masih relevan untuk enterprise SSO legacy; OIDC untuk modern/mobile/API.

**LDAP/Active Directory**

- DIT, schema, DN, bind (simple/SASL), search filter, paged results, referrals, StartTLS.
- AD: UPN, sAMAccountName, group nesting, Kerberos, SPN, keytab, gMSA.
- LDAP signing/channel binding; tier 0; Kerberoasting; pass-the-hash; DCSync.
- Jangan simpan password user; gunakan bind atau federation.

**Authorization**

- RBAC (NIST INCITS 359), ABAC (XACML), ReBAC (Zanzibar).
- PDP/PEP/PIP/PAP; policy-as-code (OPA/Rego, Cedar); decision log.
- SoD (separation of duties), least privilege, entitlement review.
- Deny-by-default; policy tests; jangan menaruh policy di handler secara ad hoc.

**FIDO2/WebAuthn**

- Authenticator, client, RP; credential ID; public key; signCount; AAGUID.
- Attestation: none/indirect/direct; format packed/tpm/android-key/apple.
- Resident key/passkey; user verification; conditional UI; RP ID/origin binding.
- Clone detection via signCount; recovery flow; attestation allowlist untuk enterprise.

**IAM/CIAM**

- Workforce IAM vs CIAM: lifecycle, scale, consent, privacy, social login, progressive profiling.
- Keycloak: realm, client, identity brokering, user federation, authorization services (UMA), SPI.
- Ping (PingAM/PingFederate), ForgeRock AM/IDM/DS (Thales), Okta/Auth0, Entra ID.
- SCIM provisioning; directory sync; multi-tenancy; session management; risk-based auth.

### 4.3 Hands-on lab

#### Lab 3.1 - Keycloak + OIDC authorization code + PKCE

Jalankan Keycloak + Postgres:

```yaml
services:
  postgres:
    image: postgres:16
    environment:
      POSTGRES_DB: keycloak
      POSTGRES_USER: keycloak
      POSTGRES_PASSWORD: keycloak
  keycloak:
    image: quay.io/keycloak/keycloak:26.4
    command: ["start-dev", "--http-port=8080"]
    environment:
      KC_BOOTSTRAP_ADMIN_USERNAME: admin
      KC_BOOTSTRAP_ADMIN_PASSWORD: admin
      KC_DB: postgres
      KC_DB_URL: jdbc:postgresql://postgres:5432/keycloak
      KC_DB_USERNAME: keycloak
      KC_DB_PASSWORD: keycloak
    ports: ["8080:8080"]
```

Buat realm `lab`, client `go-api` (public, PKCE), roles, groups, user. Di Go:

```go
provider, _ := oidc.NewProvider(ctx, "http://localhost:8080/realms/lab")
oauth2Config := oauth2.Config{
  ClientID:    "go-api",
  Endpoint:    provider.Endpoint(),
  RedirectURL: "http://localhost:8081/callback",
  Scopes:      []string{oidc.ScopeOpenID, "profile", "email"},
}

// Dua objek berbeda: PKCE verifier (string) vs ID token verifier.
pkceVerifier := oauth2.GenerateVerifier()
state := randomState()
nonce := randomNonce()

authURL := oauth2Config.AuthCodeURL(
  state,
  oauth2.S256ChallengeOption(pkceVerifier),
  oauth2.SetAuthURLParam("nonce", nonce),
)

// Callback: validasi state dulu, baru exchange.
token, err := oauth2Config.Exchange(ctx, code, oauth2.VerifierOption(pkceVerifier))

rawIDToken, ok := token.Extra("id_token").(string)
idToken, err := provider.Verifier(&oidc.Config{ClientID: "go-api"}).Verify(ctx, rawIDToken)
if idToken.Nonce != nonce { /* reject */ }
```

`oauth2.S256ChallengeOption` dan `oauth2.VerifierOption` menerima **PKCE code
verifier string**, bukan `*oidc.IDTokenVerifier`. Jangan memberi nama keduanya
`verifier`. Implementasikan `randomState`/`randomNonce` dengan `crypto/rand` dan
base64url. Validasi `state` dan `nonce` secara manual. Uji rotasi JWKS, refresh
token rotation, introspection, logout.

Gunakan `oauth2.S256ChallengeOption(verifier)` dan `oauth2.VerifierOption(verifier)`. Validasi `state` dan `nonce` secara manual. Uji rotasi JWKS, refresh token rotation, introspection, logout.

**Acceptance criteria:** login flow; ID token valid; wrong `aud`/`iss`/expired ditolak; JWKS rotation tanpa restart; refresh rotation; logout; client credentials untuk service-to-service dengan scope terbatas dan audience API (bukan audience client).

#### Lab 3.2 - Integrasi OIDC + RBAC ke repo ini

- Tambahkan `user_roles` dan principal terketik: `Subject`, `Email`, `Roles`, `Permissions`, `Tenant`, `AMR`, `AuthTime`.
- Middleware `RequirePermission("user:read")`; deny-by-default.
- Ganti `ctx.Set("user", claims["id"])` dengan `Principal`.
- Test: user hanya bisa akses tenant sendiri; tanpa role → 403; IDOR; privilege escalation; admin MFA.

**Acceptance criteria:** semua endpoint sensitif terlindungi; test RBAC; audit event; tidak ada `float64` di context.

#### Lab 3.3 - SAML SP di Go

Gunakan `github.com/crewjam/saml` sebagai SP, Keycloak sebagai IdP. Uji SP-initiated SSO, signed assertion, audience, InResponseTo, clock skew. Buat respons SAML palsu untuk XSW dan pastikan ditolak.

**Acceptance criteria:** assertion valid diterima; unsigned/replayed/wrong audience ditolak; XSW ditolak; metadata benar.

#### Lab 3.4 - LDAP/AD

OpenLDAP atau Samba AD di Docker. Implementasikan bind, search, paged results, group nesting. Gunakan `ldap.EscapeFilter`; uji LDAP injection (`*)(uid=*`). Uji StartTLS dan least-privilege service account.

**Acceptance criteria:** paged search; nested group; injection blocked; TLS; audit bind failure.

#### Lab 3.5 - WebAuthn/passkey

Gunakan `github.com/go-webauthn/webauthn`. Registrasi dan login; resident key; user verification; attestation none vs direct; signCount clone detection; recovery flow.

**Acceptance criteria:** register/login; RP ID/origin salah ditolak; clone detection; recovery aman; tidak ada private key di server.

#### Lab 3.6 - ABAC dengan OPA/Cedar

Buat policy untuk `user:read` dengan kondisi tenant, waktu, dan amount. Uji policy dengan unit test; log decision; pastikan deny-by-default.

**Acceptance criteria:** policy test; SoD; audit decision; latency terukur.

#### Deliverable 3.7 - Product comparison: Keycloak vs Ping vs ForgeRock

Buat matrix 10 dimensi: deployment model, clustering/HA, protocol support, identity brokering, user federation, authorization model, extensibility (SPI/plugin), observability, licensing/TCO, upgrade path. Tambahkan rekomendasi untuk dua skenario: workforce 5.000 user dan CIAM 5 juta user. Sertakan alasan, bukan hanya skor.

### 4.4 Pertanyaan jebakan interview

**Q1. OAuth 2.0 vs OIDC vs SAML - kapan pakai apa?**

- **Yang dinilai:** tidak mencampur authorization dan authentication.
- **Jawaban yang diharapkan:** OAuth 2.0 untuk delegated authorization/API access; OIDC di atas OAuth untuk authentication (ID token); SAML untuk enterprise SSO legacy, metadata, dan banyak vendor. OIDC lebih cocok untuk mobile/SPA/API; SAML kuat di enterprise tetapi kompleks (canonicalization, XSW). Pilihan ditentukan oleh ekosistem klien, bukan preferensi pribadi.
- **Red flag:** "OIDC adalah OAuth" atau "SAML sudah mati".

**Q2. SPA menyimpan client secret. Boleh?**

- **Yang dinilai:** pemahaman public client dan token handling.
- **Jawaban yang diharapkan:** tidak. SPA adalah public client; gunakan PKCE, tanpa secret. Untuk keamanan lebih tinggi, gunakan BFF (backend-for-frontend) yang menyimpan token di server dan memakai cookie HttpOnly/Secure/SameSite. Refresh token rotation, DPoP jika perlu. Jangan simpan token di localStorage tanpa mitigasi XSS.
- **Red flag:** "secret di obfuscated JS aman".

**Q3. JWT stateless - bagaimana revoke?**

- **Yang dinilai:** trade-off stateless vs revocation.
- **Jawaban yang diharapkan:** access token pendek (5–15 menit) + refresh token rotation; `jti` denylist di Redis untuk emergency; token version per user; introspection untuk token sensitif. Tidak ada revocation instan tanpa state; pilih latency vs control.
- **Red flag:** "JWT tidak bisa direvoke" tanpa solusi.

**Q4. Kenapa ID token tidak boleh dipakai untuk call API?**

- **Yang dinilai:** audience/type confusion.
- **Jawaban yang diharapkan:** ID token adalah bukti autentikasi untuk client, audience-nya client ID, bukan API. Access token punya audience/scope untuk resource server. Memakai ID token membuka token substitution dan privilege confusion. Validasi `aud`, `azp`, `typ`, dan scope.
- **Red flag:** memakai ID token sebagai bearer token API.

**Q5. SAML XSW - bagaimana mencegahnya?**

- **Yang dinilai:** pemahaman XML signature dan validasi.
- **Jawaban yang diharapkan:** pastikan signature diverifikasi pada elemen yang benar (bukan clone), gunakan library yang hardened, validasi Reference URI, hanya satu assertion, audience, InResponseTo, replay cache, clock skew, dan disable XXE. Jangan parsing XML dengan regex/string.
- **Red flag:** "SAML aman karena signed".

**Q6. LDAP injection dan AD tiering?**

- **Yang dinilai:** praktik AD hardening.
- **Jawaban yang diharapkan:** escape filter, least-privilege bind, gMSA, LDAP signing/channel binding, tier 0 isolation, PAW, monitor Kerberoasting, rotate krbtgt, limit DCSync. Jangan memakai akun domain admin untuk aplikasi.
- **Red flag:** bind dengan domain admin.

**Q7. RBAC vs ABAC vs ReBAC untuk bank?**

- **Yang dinilai:** kemampuan memilih model sesuai kebutuhan.
- **Jawaban yang diharapkan:** hybrid. RBAC untuk coarse-grained role (teller, supervisor, auditor); ABAC untuk context (branch, amount, time, risk); ReBAC untuk hierarki (customer → account → transaction). PDP terpusat, PEP di service, policy tests, SoD, audit. Jangan memaksakan satu model untuk semua.
- **Red flag:** "ABAC selalu lebih baik".

**Q8. WebAuthn attestation wajib?**

- **Yang dinilai:** privacy vs assurance.
- **Jawaban yang diharapkan:** tidak selalu. Attestation memberi provenance authenticator, tetapi mengurangi privacy dan bisa memecahkan passkey cross-device. Untuk enterprise, allowlist attestation tertentu; untuk consumer, `none` sering cukup dengan risk signals. Recovery tetap weakest link.
- **Red flag:** menganggap attestation = anti-phishing otomatis.

**Q9. Keycloak untuk 10 juta user?**

- **Yang dinilai:** pemahaman arsitektur produk.
- **Jawaban yang diharapkan:** cluster Keycloak, Infinispan, database sizing, session externalization, token size, brokering, rate limiting, custom SPI, upgrade path, observability. Untuk skala besar, pertimbangkan partitioning realm/tenant dan caching; uji login storm. Bandingkan dengan Ping/ForgeRock dari sisi TCO dan fitur.
- **Red flag:** "tinggal scale horizontally".

---

## 5. Fase 4 - Perspektif Tech Lead & IT Consulting

**Minggu 13–16. Outcome:** Anda bisa memimpin discovery, menulis HLD/LLD, memodelkan threat, memetakan compliance, mengestimasi solusi, dan mempertahankan keputusan di depan klien.

### 5.1 Mental model

Tech Lead menghasilkan **keputusan di bawah ketidakpastian**, dengan bukti dan pemilik risiko. Arsitektur adalah kumpulan keputusan yang mahal diubah. Consulting adalah membuat klien **memiliki keputusan** dan risiko residual, bukan hanya menyetujui slide. Dokumen yang baik mengurangi biaya koordinasi; dokumen yang buruk menciptakan false confidence.

### 5.2 Konsep inti

**HLD/LLD**

- HLD: context, container, component; trust boundaries; data flow; NFR (availability, scalability, latency, security, compliance, operability); integrations; HA/DR; capacity; SLO; RTO/RPO; key ceremony; migration.
- LLD: API contract, data model, sequence diagram, error handling, config, deployment, observability, failure mode, test strategy.
- C4 model; ADR; decision log; risk register.

**Threat modeling**

- DFD + trust boundaries; STRIDE per boundary; LINDDUN untuk privacy; attack trees.
- Risk rating: likelihood × impact; CVSS untuk technical severity; business impact untuk prioritization.
- Controls, residual risk, verification, owner.
- Identity-specific threats: CA compromise, token theft, replay, mix-up, open redirect, XSW, LDAP injection, Kerberoasting, consent phishing, MFA fatigue, recovery takeover.

**Compliance dan audit**

- **FIPS 140-3:** module validation, level, certificate number; 140-2 legacy.
- **ISO/IEC 27001:2022:** ISMS, Annex A (93 controls), scope, certification body.
- **SOC 2 Type II:** operational effectiveness over period.
- **PCI DSS 4.0:** key management, TLS, MFA, logging; future-dated requirements effective 2025.
- **eIDAS:** QWAC/QSeal, eIDAS 2.0/EUDI Wallet.
- **Indonesia:** UU PDP 27/2022; UU ITE 11/2008, 19/2016, 1/2024; PP 71/2019; POJK/BI untuk sektor keuangan; BSSN/Komdigi.
- **PSrE/TTE:** PSrE adalah penyelenggara sertifikasi elektronik; TTE tersertifikasi vs tidak tersertifikasi punya konsekuensi legal berbeda. Pahami legal validity, verifikasi identitas, audit, dan kewajiban penyelenggara; petakan ke UU ITE/PP 71/2019 dan ketentuan sektor.
- **NIST:** SP 800-63-4, 800-57, 800-207, CSF 2.0, 800-53.

**Estimasi dan proposal**

- WBS; bottom-up; three-point (PERT); risk reserve; assumptions/dependencies/exclusions.
- TCO: license, HSM capex/opex, cloud KMS, FTE, support, training, migration.
- Pricing model: fixed-price, T&M, retainer; change control.
- Acceptance criteria; out-of-scope; RAID log; RACI.

**Delivery**

- Discovery → PoC → pilot → waves → rollback → hypercare → handover.
- Success metrics: issuance latency, renewal success rate, revocation propagation, login success rate, MFA adoption, mean time to rotate.
- Runbook: CA compromise, HSM outage, Vault sealed, IdP down, cert expiry, key ceremony.

**Crypto agility dan PQC**

- Inventory algoritma/key; abstraction layer; hybrid key exchange (X25519MLKEM768); FIPS 203/204/205; CNSA 2.0 timeline; harvest-now-decrypt-later.
- Jangan tunggu PQC untuk mulai inventory dan agility.

### 5.3 Hands-on deliverables

#### Deliverable 4.1 - HLD/LLD untuk skenario bank

Skenario: bank dengan 300 aplikasi internal, 5.000 karyawan, 2 data center, regulator OJK, ingin mTLS service-to-service, SSO karyawan, dan private PKI.

Hasilkan 10–15 halaman:

- Context & container diagram; trust boundary.
- NFR table: availability 99.95%, issuance p95 <2s, revocation propagation <5 menit, RTO 1 jam, RPO 15 menit.
- Sequence: enrollment, mTLS handshake, OIDC login, cert rotation, CA compromise.
- Capacity: issuance/day, HSM sign/s, CRL size, OCSP QPS.
- Failure mode: HSM down, Vault sealed, IdP down, intermediate compromise.
- ADR: root offline vs cloud HSM, Vault vs cert-manager, Keycloak vs Ping.

#### Deliverable 4.2 - Threat model

Buat DFD, tandai trust boundary, lalu STRIDE per boundary. Fokus pada:

- CA compromise (root/intermediate).
- Token theft/replay (OAuth/OIDC).
- SAML XSW.
- HSM outage.
- DNS takeover untuk ACME DNS-01.
- Supply chain library.

Untuk setiap threat: attack path, kontrol, residual risk, owner, verifikasi.

#### Deliverable 4.3 - Compliance matrix

Tabel: control → requirement → evidence → owner → status → gap remediation.
Contoh: FIPS 140-3 module cert, ISO 27001 A.8, PCI DSS 3/4/8, UU PDP consent/breach, PSrE/TTE.

#### Deliverable 4.4 - Estimasi 6 bulan

WBS: discovery, PKI design, HSM procurement, build, migration waves, testing, hypercare. Hitung man-days, licensing, risk reserve 20%, assumptions, exclusions, acceptance criteria. Presentasikan dalam 10 slide.

#### Deliverable 4.5 - Capstone

Integrasikan semuanya ke repo ini:

- `cmd/pki-inspect`, `internal/pki`, `internal/identity`, `internal/authz`, `internal/keymanager`.
- `deploy/lab/docker-compose.yml`: step-ca, Vault, Keycloak, Postgres, OpenLDAP.
- mTLS service-to-service; OIDC SSO; RBAC/ABAC; audit; Prometheus metrics.
- `docs/adr/`, `docs/runbooks/`, `docs/threat-model.md`.
- Demo 10 menit + postmortem.

### 5.4 Pertanyaan jebakan interview

**Q1. CA compromise jam 2 pagi. Anda incident commander. Apa 10 langkah pertama?**

- **Yang dinilai:** kepemimpinan, containment, komunikasi, regulasi.
- **Jawaban yang diharapkan:** pastikan safety; aktifkan bridge; tentukan severity; isolasi CA/HSM; hentikan issuance; kumpulkan evidence; tentukan scope (root/intermediate/leaf); panggil legal/compliance/komunikasi; siapkan trust anchor rotation; komunikasi ke stakeholder; postmortem. Delegasikan, jangan mengerjakan semua sendiri.
- **Red flag:** langsung re-issue tanpa containment.

**Q2. Klien ingin sertifikat 10 tahun untuk perangkat OT. Bagaimana Anda merespons?**

- **Yang dinilai:** regulatory nuance dan risk acceptance.
- **Jawaban yang diharapkan:** CA/B Forum Ballot SC-081 membatasi sertifikat
  public TLS: maksimum 200 hari sejak 15 Maret 2026, 100 hari sejak 15 Maret
  2027, dan 47 hari sejak 15 Maret 2029. Untuk internal/OT, masa berlaku panjang
  mungkin perlu karena vendor constraint, tetapi harus ada compensating
  controls: inventory, manual rotation runbook, network segmentation,
  monitoring, exception approval, dan risk acceptance yang ditandatangani.
  Jangan diam-diam melanggar policy.
- **Red flag:** "tidak boleh" tanpa memberi jalan; atau "boleh saja" tanpa kontrol.

**Q3. Estimasi RFP dalam 48 jam dengan requirement tidak lengkap.**

- **Yang dinilai:** pragmatisme dan manajemen asumsi.
- **Jawaban yang diharapkan:** daftar asumsi dan pertanyaan klarifikasi; scope boundary; parametric + bottom-up; risk reserve; exclusions; change control; tandai confidence level. Jangan memberi fixed price untuk scope yang belum jelas; berikan range dan syarat.
- **Red flag:** angka tanpa asumsi.

**Q4. Migrasi 400 aplikasi dari self-signed ke private CA tanpa downtime.**

- **Yang dinilai:** delivery sequencing.
- **Jawaban yang diharapkan:** discovery/inventory; klasifikasi aplikasi; pilot 5–10; SDK/config standard; trust bundle distribution; dual-run; wave migration; rollback; metrics; exception process. Mulai dari yang low-risk, bukan yang paling strategis.
- **Red flag:** big-bang migration.

**Q5. Audit FIPS/ISO/PCI - evidence apa yang Anda siapkan?**

- **Yang dinilai:** operability dan audit mindset.
- **Jawaban yang diharapkan:** control matrix; module certificate; key ceremony records; access reviews; change management; audit logs; SoD; incident records; test evidence; vendor attestations. Pastikan evidence dapat direproduksi, bukan screenshot ad hoc.
- **Red flag:** "dokumen ada di laptop saya".

**Q6. Build vs buy IAM?**

- **Yang dinilai:** TCO dan strategic fit.
- **Jawaban yang diharapkan:** bandingkan time-to-market, fitur, compliance, customization, lock-in, staffing, roadmap 5 tahun, dan biaya total. Build jika differentiation inti dan tim kuat; buy jika commodity dan butuh compliance cepat. Hybrid sering realistis.
- **Red flag:** "build selalu lebih murah".

**Q7. PQC: apa yang Anda lakukan tahun ini?**

- **Yang dinilai:** crypto agility, bukan hype.
- **Jawaban yang diharapkan:** inventory algoritma dan key; klasifikasi data yang sensitif jangka panjang; crypto agility di arsitektur; hybrid key exchange di TLS; pantau FIPS 203/204/205 dan roadmap HSM/vendor; CNSA 2.0 timeline; jangan rip-and-replace.
- **Red flag:** "tunggu standar final" tanpa inventory.

**Q8. Bagaimana Anda mengatakan "tidak" ke klien?**

- **Yang dinilai:** consulting judgment.
- **Jawaban yang diharapkan:** framing risiko, opsi, trade-off, biaya; dokumentasikan residual risk; minta keputusan tertulis; eskalasi jika perlu. "Tidak" bukan penolakan, tetapi pilihan yang diinformasikan.
- **Red flag:** konfrontatif atau menyerah tanpa opsi.

---

## 6. Jadwal 16 minggu

| Minggu | Fase | Fokus                                 | Lab/Artefak                                                  |
| ------ | ---- | ------------------------------------- | ------------------------------------------------------------ |
| 1      | 1    | Crypto primitives, X.509 anatomy, CSR | Lab 1.0 + 1.1 di `x509inspect`; ADR algoritma                |
| 2      | 1    | Parsing, chain, CRL/OCSP              | Lab 1.2 `pki-inspect` stage 0–4 di `x509inspect`; Lab 1.4    |
| 3      | 1    | TLS 1.3, mTLS, revocation gap         | Lab 1.3 di `go-rest-template`                                |
| 4      | 1    | JWT/OIDC hardening                    | Lab 1.5: wiring OIDC + negative tests; mock interview fase 1 |
| 5      | 2    | Key hierarchy, HSM, PKCS#11           | Lab 2.1 SoftHSM                                              |
| 6      | 2    | Vault, cloud KMS, envelope encryption | Lab 2.2 Vault PKI/Transit                                    |
| 7      | 2    | ACME, EST/SCEP, cert-manager          | Lab 2.3/2.4                                                  |
| 8      | 2    | CLM, inventory, renewal               | Lab 2.5; mock interview fase 2                               |
| 9      | 3    | OAuth 2.0, OIDC, PKCE                 | Lab 3.1 Keycloak                                             |
| 10     | 3    | Integrasi OIDC + RBAC; SAML           | Lab 3.2 di `go-rest-template`; Lab 3.3                       |
| 11     | 3    | LDAP/AD, WebAuthn                     | Lab 3.4/3.5                                                  |
| 12     | 3    | ABAC/OPA, CIAM architecture           | Lab 3.6; Deliverable 3.7; mock interview fase 3              |
| 13     | 4    | HLD/LLD, threat modeling              | Deliverable 4.1/4.2                                          |
| 14     | 4    | Compliance, estimation                | Deliverable 4.3/4.4                                          |
| 15     | 4    | Capstone integration                  | Deliverable 4.5 lintas `x509inspect` + `go-rest-template`    |
| 16     | 4    | Mock interview, portfolio, presentasi | Final review                                                 |

Minggu 2 mengasumsikan stage 0 `pki-inspect` sudah jalan. Jika belum, pindahkan
CRL/OCSP ke minggu 3 dan geser mTLS ke minggu 4; jangan memadatkan lab.

Jika hanya punya 6 jam/minggu, regangkan menjadi 32 minggu. Jangan memadatkan lab; lab yang dipadatkan menghasilkan pemahaman permukaan yang langsung terlihat di interview.

---

## 7. Portofolio dan persiapan interview

### 7.1 Struktur portofolio

```text
x509inspect/
  cmd/pki-inspect/
    main.go
    cli.go
    inspect.go
    constants.go
    types.go
    input.go
    certinfo.go
    chain.go
    keys.go
    verify.go
    inspect_test.go
    testdata/
  docs/
    design.md
    roadmap.md
    adr/
      0001-scope-limits.md
  deploy/lab/
    docker-compose.yml
  README.md

go-rest-template/
  pkg/jwt/
  pkg/oidc/
  internal/
    auth/
    middlewares/
    routes/
  docs/
    adr/
      0001-jwt-signing.md
    implementation/
      01-jwt.md
      02-pki-inspect.md   # referensi historis; CLI pindah ke x509inspect
      03-pki-lab.md
    runbooks/
      ca-compromise.md
      hsm-outage.md
      cert-rotation.md
      idp-outage.md
  test/integration/
```

Jangan menaruh `cmd/pki-inspect` di `go-rest-template`; CLI itu sudah pindah ke
`x509inspect`. Dokumen `02-pki-inspect.md` hanya referensi historis.

### 7.2 Tiga cerita utama

1. **Login hardening, bukan “auth bypass”.** Jelaskan temuan yang benar-benar
   ada: timing/enumeration pada login, dummy bcrypt compare, validasi password
   72-byte, JWT allowlist, dan test negatif. Jangan mengklaim “bypass” tanpa
   bukti eksploitasi.
2. **CA hierarchy → mTLS migration.** Root/intermediate/leaf, SAN/EKU, CRL/OCSP,
   rotasi, rollback. Gunakan `pki-inspect` sebagai alat diagnosa, bukan sebagai
   enforcement point.
3. **OIDC + RBAC.** Keycloak, PKCE, JWKS rotation, principal, permission
   middleware, IDOR/privilege escalation test. Sebutkan bahwa `pkg/oidc` sudah
   ada tetapi belum di-wire.

### 7.3 Whiteboard prompts

- Desain private PKI untuk 500 service di 3 region.
- Desain CIAM untuk bank dengan 10 juta customer.
- Migrasi SAML ke OIDC tanpa memutus SSO.
- Revoke 10.000 sertifikat dalam 15 menit.
- HSM primary down; jelaskan failover dan data integrity.
- Klien ingin "zero trust" dalam 6 bulan; apa yang realistis?

### 7.4 Mock interview loop

| Sesi | Fokus                                 | Durasi   |
| ---- | ------------------------------------- | -------- |
| 1    | PKI deep dive + troubleshooting       | 60 menit |
| 2    | Identity protocol design (OIDC/SAML)  | 60 menit |
| 3    | Incident/leadership + consulting case | 60 menit |
| 4    | Estimation + HLD review               | 60 menit |

Rekam diri Anda. Perhatikan apakah Anda menyebut trade-off, edge case, dan siapa pemilik risiko.

---

## 8. Referensi inti

**Spesifikasi**

- RFC 5280 (X.509), RFC 6960 (OCSP), RFC 2986 (PKCS#10), RFC 8446 (TLS 1.3),
  RFC 8555 (ACME), RFC 7030 (EST), RFC 4210 (CMP).
- RFC 6749/6750 (OAuth 2.0), RFC 7636 (PKCE), RFC 9068 (JWT access token), RFC 9449 (DPoP), RFC 8705 (mTLS-bound), RFC 7662 (introspection), RFC 7009 (revocation), RFC 9700 (OAuth Security BCP).
- OIDC Core 1.0, OIDC Discovery, Front/Back-Channel Logout.
- SAML 2.0 Core/Bindings/Profiles/Metadata.
- W3C WebAuthn, CTAP 2.1.
- RFC 6962 (CT), RFC 8659 (CAA).

**Standar dan compliance**

- NIST SP 800-57 Pt1 Rev5 (key management), SP 800-52 Rev2 (TLS), SP 800-63-4 (digital identity), SP 800-207 (zero trust), CSF 2.0.
- FIPS 140-3, FIPS 186-5, FIPS 203/204/205 (PQC).
- ISO/IEC 27001:2022, ISO/IEC 27017/27018.
- PCI DSS 4.0.
- CA/B Forum SC-081: 200 hari (15 Mar 2026), 100 hari (15 Mar 2027), 47 hari
  (15 Mar 2029) untuk public TLS.
- Let's Encrypt: penghentian OCSP responder dan transisi ke CRL
- UU PDP 27/2022; UU ITE 11/2008, 19/2016, 1/2024; PP 71/2019; ketentuan PSrE/TTE; POJK/BI terkait TI dan cyber.

**Buku dan dokumentasi**

- Ivan Ristić, _Bulletproof TLS and PKI_; _OpenSSL Cookbook_.
- Ross Anderson, _Security Engineering_.
- Google, _Building Secure and Reliable Systems_.
- Justin Richer, _OAuth 2 in Action_.
- Keycloak, HashiCorp Vault, cert-manager, step-ca documentation.

---

## 9. Checklist kesiapan

- [ ] Saya bisa menjelaskan path validation RFC 5280 tanpa membaca catatan.
- [ ] Saya bisa membuat CA hierarchy yang lolos `openssl verify` dan menjelaskan setiap extension.
- [ ] Saya bisa mengimplementasikan mTLS dan menjelaskan revocation gap di Go.
- [ ] Saya bisa mengintegrasikan SoftHSM via PKCS#11 dan membuktikan key
      non-exportable; saya tidak mengklaim operasi HSM produksi.
- [ ] Saya bisa mengoperasikan Vault PKI/Transit di lab/dev mode dan menjelaskan
      seal/unseal serta desain auto-unseal produksi.
- [ ] Saya bisa mengotomatisasi ACME/cert-manager dan mendesain CLM inventory.
- [ ] Saya bisa mengimplementasikan OIDC + PKCE dan memvalidasi ID token dengan benar.
- [ ] Saya bisa mengimplementasikan RBAC/ABAC dan membuktikan deny-by-default.
- [ ] Saya bisa membedakan OAuth, OIDC, SAML, LDAP, WebAuthn dan memilih sesuai konteks.
- [ ] Saya bisa menulis HLD/LLD, threat model, dan compliance matrix.
- [ ] Saya bisa mengestimasi proyek 6 bulan dengan asumsi dan risk reserve.
- [ ] Saya punya 3 cerita interview dengan bukti kode/test/diagram.
- [ ] Saya sudah menyelesaikan 4 mock interview dan mendapat feedback.
- [ ] Saya bisa menjelaskan batas klaim lab ini: bukan production PKI/HSM/ISO.
- [ ] Saya bisa menunjukkan minimal satu test negatif untuk setiap kontrol.
- [ ] Saya bisa menjelaskan revocation gap di Go dan kapan CRL/OCSP dicek.
- [ ] Saya bisa menjelaskan kenapa `pki-inspect` bukan komponen runtime.
- [ ] Saya bisa menjelaskan kenapa `x509inspect` dan `go-rest-template` dipisah.

Jika semua tercentang, Anda bukan hanya "siap interview"; Anda punya bahan untuk memimpin discovery pertama dengan klien.
