# Implementasi `cmd/pki-inspect`

Panduan membangun ulang CLI inspeksi X.509 dari stub kosong.

- **Target:** CLI read-only yang mem-parse certificate/key/CRL, memverifikasi
  chain, hostname, EKU, key matching, dan status revocation.
- **Bukan target:** certificate authority, revocation responder, policy engine
  production, atau parser ASN.1 buatan sendiri.
- **Kode sekarang:** stage 2 - `-cert`, `-key`, `-ca`, `-intermediate`,
  `-host`, `-purpose`, `-at`, dan `-json`. Parsing PEM/DER, key matching, dan
  verifikasi chain/hostname/EKU sudah ada. CRL/OCSP dan exit `5` belum.

---

## 1. Target struktur file

```text
cmd/pki-inspect/
  main.go        # entrypoint: os.Exit(run(...))
  cli.go         # flag parsing, output manusia/JSON, exit code
  inspect.go     # pipeline: parse -> key match -> verify -> report
  constants.go   # exit code, batas input, error sentinel
  types.go       # Options, Result, CertInfo, KeyInfo, VerificationInfo
  input.go       # baca file terbatas, parse certificate/private key
  certinfo.go    # mapping x509.Certificate -> CertInfo
  chain.go       # load roots/intermediate ke CertPool
  keys.go        # purpose -> ExtKeyUsage, public-key comparison
  verify.go      # klasifikasi error x509.Verify -> exit code
  inspect_test.go
  testdata/
    gen.go       # generator fixture, di-commit
    *.crt *.key *.pem
  README.md
```

testdata/ belum dibuat; fixture stage 1/2 masih dibangun in-memory di
inspect_test.go. Pindahkan ke testdata/ saat masuk stage 3/4 supaya CRL dan
OCSP punya file nyata.

**DO** pisahkan I/O (flag, file, stdout) dari logika inspeksi supaya bisa
dites tanpa proses eksternal.
**DON'T** menaruh semua logika di `main()`.

---

## 2. Model hasil

Definisikan struct hasil yang stabil, misalnya:

```go
type Result struct {
    Certificate  CertInfo
    Chain        []CertInfo
    Key          *KeyInfo
    Verification VerificationInfo
    Revocation   *RevocationInfo
    ExitCode     int
}
```

`CertInfo` minimal memuat:

- subject, issuer, serial
- notBefore, notAfter
- DNS/IP/URI/email SAN
- key usage dan extended key usage
- `IsCA`, basic constraints, path length
- SKI/AKI
- signature algorithm dan public key algorithm
- CRL distribution points, OCSP servers, AIA
- unhandled critical extensions

**DO** pertahankan tipe hasil yang bisa di-encode ke JSON.
**DON'T** mencetak langsung dari fungsi inspeksi; cetak di lapisan report.

---

## 3. Flag yang harus didukung

| Flag            | Arti                                   |
| --------------- | -------------------------------------- |
| `-cert`         | leaf certificate (PEM atau DER), wajib |
| `-key`          | private key untuk cek kecocokan        |
| `-ca`           | trust anchor; default system roots     |
| `-intermediate` | intermediate CA                        |
| `-crl`          | file CRL                               |
| `-ocsp`         | URL responder OCSP                     |
| `-host`         | hostname untuk verifikasi SAN          |
| `-purpose`      | `server`, `client`, atau `any`         |
| `-at`           | waktu verifikasi RFC3339               |
| `-json`         | output JSON                            |

**DO** validasi flag dan tampilkan usage ke stderr.
**DON'T** mengizinkan `-cert` kosong atau `-purpose` tak dikenal.

---

## 4. Langkah 0 — parsing

Implementasikan:

- `parseCertificates(path) ([]*x509.Certificate, error)`
  - baca file; decode semua blok `CERTIFICATE` dari PEM;
  - jika tidak ada blok PEM, coba `x509.ParseCertificate` untuk DER;
  - tolak file kosong.
- `parsePrivateKey(path) (crypto.Signer, error)`
  - dukung PKCS#8, PKCS#1, EC;
  - pastikan hasilnya `crypto.Signer`.

**DO** gunakan `encoding/pem` dan `crypto/x509`; batasi ukuran file.
**DON'T** menulis parser ASN.1 sendiri dan jangan mencetak isi private key.

---

## 5. Langkah 1 — key matching

Jika `-key` diberikan:

1. Parse private key.
2. Bandingkan public key-nya dengan `leaf.PublicKey`.
3. Cara aman: `x509.MarshalPKIXPublicKey` keduanya lalu `bytes.Equal`.

**DO** laporkan `Matches: false` sebagai kegagalan (exit code khusus).
**DON'T** membandingkan dengan string atau hanya modulus tanpa validasi tipe.

---

## 6. Langkah 2 — chain, hostname, dan EKU

Gunakan `leaf.Verify(x509.VerifyOptions{...})`:

- `Roots`: dari `-ca` atau `x509.SystemCertPool()`
- `Intermediates`: dari `-intermediate` + sisa chain di `-cert`
- `DNSName`: dari `-host`
- `KeyUsages`: sesuai `-purpose`
- `CurrentTime`: dari `-at` atau `time.Now()`

Petakan error ke kategori:

| Error                                           | Kategori                |
| ----------------------------------------------- | ----------------------- |
| `x509.HostnameError`                            | hostname mismatch       |
| `x509.CertificateInvalidError` reason `Expired` | expired / not yet valid |
| lainnya                                         | chain invalid           |

**DO** biarkan standard library membangun path.
**DON'T** mempercayai `CN` untuk hostname dan jangan menganggap signature valid
berarti certificate valid.

---

## 7. Langkah 3 — CRL

Implementasikan `checkCRL`:

1. Parse PEM/DER dengan `x509.ParseRevocationList`.
2. Cek `ThisUpdate`/`NextUpdate` terhadap `-at` → `Fresh`.
3. Verifikasi signature dengan `crl.CheckSignatureFrom(issuer)`.
4. Cari serial leaf di `crl.RevokedCertificates`.
5. Simpan `RevokedAt` jika ada.

**DO** membedakan "tidak ada di CRL" dari "CRL tidak bisa diverifikasi" atau
"CRL kedaluwarsa".
**DON'T** melaporkan `revoked=false` saat signature CRL gagal diverifikasi.

---

## 8. Langkah 4 — OCSP

Implementasikan `checkOCSP`:

1. `ocsp.CreateRequest(leaf, issuer, nil)`.
2. POST dengan timeout dan batas ukuran response.
3. `ocsp.ParseResponseForCert`.
4. Petakan status: `good`, `revoked`, `unknown`.
5. Verifikasi signature response (`CheckSignatureFrom`).
6. Simpan `ThisUpdate`/`NextUpdate`.

OCSP butuh issuer certificate. Jika issuer tidak ditemukan, keluar dengan error
yang jelas, bukan menebak.

**DO** hard-fail atau tandai "unknown" secara eksplisit.
**DON'T** soft-fail tanpa menyebutkannya di output.

---

## 9. Langkah 5 — output dan exit code

Kontrak exit code:

| Code | Arti                    |
| ---- | ----------------------- |
| `0`  | valid                   |
| `1`  | usage / parse error     |
| `2`  | chain invalid           |
| `3`  | hostname mismatch       |
| `4`  | expired / not yet valid |
| `5`  | revoked (CRL/OCSP)      |
| `6`  | private key tidak cocok |

Output manusiawi harus memuat: subject, issuer, validity, SAN, EKU, chain,
hasil verifikasi, dan status revocation. Output `-json` memakai struct yang
sama.

**DO** urutkan prioritas: revocation dan key mismatch tidak boleh tertutup oleh
status chain yang valid.
**DON'T** mengembalikan `0` hanya karena berhasil mem-parse file.

---

## 10. Langkah 6 — fixture dan test

Buat `testdata/gen.go` yang menghasilkan:

- root CA
- intermediate CA
- server valid (`localhost`, `127.0.0.1`, `::1`)
- client dengan URI SAN `spiffe://...`
- expired
- not-yet-valid
- wrong host
- wrong EKU
- wrong CA
- key mismatch
- revoked + CRL
- stale CRL

Fixture harus deterministik dan **hanya untuk test**.

Test minimal:

- valid chain + host + key → exit `0`
- expired → exit `4`
- wrong host → exit `3`
- key mismatch → exit `6`
- revoked → exit `5`
- CRL signature invalid → bukan `0`
- OCSP good/revoked/unknown dengan `httptest`
- JSON output bisa di-decode

**DO** commit generator, bukan hanya hasil generate.
**DON'T** memakai key produksi atau sertifikat nyata.

---

## 11. Do / Don't ringkas

"DO"

- `crypto/x509` + `encoding/pem`, CLI tipis, hasil terstruktur.
- SAN, bukan CN.
- Verifikasi signature CRL/OCSP.
- Bedakan stale, unknown, dan not-revoked.
- Exit code terdokumentasi.
- Timeout dan batas ukuran untuk operasi network/file.

"DON'T"

- Parser X.509 sendiri.
- `InsecureSkipVerify` di mana pun.
- Menganggap parse sukses = valid.
- Soft-fail tanpa log.
- Menyimpan private key nyata di repo.

---

## 12. Definition of Done

- [ ] `go build ./cmd/pki-inspect` hijau.
- [ ] `go test ./cmd/pki-inspect` hijau.
- [ ] `go vet ./cmd/pki-inspect` bersih.
- [ ] Semua skenario fixture di atas punya test.
- [ ] Exit code sesuai kontrak.
- [ ] Output `-json` stabil dan bisa dipakai script.
- [ ] README menjelaskan flag, contoh, dan batas alat.

---

## 13. Pertanyaan yang harus bisa dijawab

- Kenapa `CN` tidak boleh dipakai untuk hostname?
- Apa bedanya chain valid, signature valid, dan certificate valid?
- Kapan memilih CRL vs OCSP? Apa itu soft-fail?
- Kenapa signature CRL/OCSP harus diverifikasi?
- Apa yang tidak dilakukan tool ini? (AIA fetching, CT, policy validation,
  live revocation infrastructure)
- Apa yang masih lab-level dari tool ini?
