# Implementasi `deploy/lab`

Panduan membangun ulang lab PKI/identity lokal: step-ca + Vault + Keycloak.

- **Target:** lab reproducible untuk issuance, secret storage, dan OIDC.
- **Bukan target:** production PKI, HA, HSM, audit ISO, atau environment
  bersama.
- **Kode sekarang:** `README.md` + `docker-compose.yml` yang hanya berisi
  komentar. Tidak ada service yang berjalan.

---

## 1. Aturan lab

1. Semua kredensial adalah default sekali pakai dan bisa dioverride lewat
   environment variable.
2. Semua port dipublikasikan ke `127.0.0.1` saja.
3. Vault memakai dev mode dan in-memory storage. Restart = data hilang.
4. Image dipin ke versi tertentu, bukan `latest`.
5. Semua state bisa dihapus dengan `down -v`.
6. Jangan pernah menyebut stack ini production-grade.

---

## 2. Peta service

| Service | Port default | Fungsi |
|---|---|---|
| `step-ca` | `9000` | ACME + JWK provisioner, root/intermediate CA |
| `vault` | `8200` | dev server, PKI engine, KV v2 |
| `vault-init` | — | one-shot bootstrap engine, role, demo secret |
| `keycloak-db` | internal `5432` | PostgreSQL untuk Keycloak |
| `keycloak` | `8080` | OIDC identity provider |

Environment variable yang harus bisa dioverride:

```text
STEPCA_PORT, STEPCA_PASSWORD
VAULT_PORT, VAULT_DEV_ROOT_TOKEN
KEYCLOAK_PORT, KEYCLOAK_ADMIN, KEYCLOAK_ADMIN_PASSWORD
KEYCLOAK_DB_PASSWORD
```

---

## 3. Langkah 0 — kerangka Compose

Tulis `docker-compose.yml` bertahap, jangan semua service sekaligus.

Mulai dari:

```yaml
name: pki-lab

services: {}
```

Lalu tambahkan satu service per langkah, jalankan `docker compose config` untuk
validasi setelah setiap penambahan.

**DO** pakai `depends_on` dengan `condition: service_healthy`.
**DON'T** menaruh password literal di file; pakai `${VAR:-default}` hanya untuk
nilai lab yang jelas-jelas lemah.

---

## 4. Langkah 1 — step-ca

Konfigurasi yang dibutuhkan:

- image dipin, mis. `smallstep/step-ca:0.30.2`;
- init name, DNS names (`localhost`, `step-ca`), address `:9000`;
- provisioner `admin` dengan password dari env;
- ACME diaktifkan;
- volume persisten untuk `/home/step`;
- health check memakai `step ca health` dengan root CA internal.

Urutan verifikasi:

1. `docker compose up -d step-ca`
2. tunggu health check hijau
3. ambil `root_ca.crt` dan `intermediate_ca.crt` dari container
4. cek `step ca health`
5. terbitkan sertifikat `localhost` lewat provisioner `admin`
6. inspeksi hasilnya dengan `pki-inspect` (setelah bagian itu selesai)

**DO** gunakan root CA lab hanya untuk trust anchor lokal.
**DON'T** memakai password provisioner yang sama dengan environment lain.

---

## 5. Langkah 2 — Vault

Service Vault:

- `hashicorp/vault:1.17`;
- command `server -dev -dev-root-token-id=... -dev-listen-address=0.0.0.0:8200`;
- `VAULT_ADDR` internal;
- `cap_add: IPC_LOCK`;
- health check `vault status`;
- port hanya loopback.

`vault-init` adalah service one-shot:

1. tunggu Vault siap;
2. aktifkan `secret/` sebagai KV v2 dan tulis satu demo secret;
3. aktifkan `pki/`, set `max-lease-ttl`;
4. generate root internal jika belum ada;
5. set `pki/config/urls` untuk AIA dan CRL;
6. buat role `lab-server` (domain `localhost,acme.local`, TTL pendek, EC P-256);
7. `restart: "no"`.

Semua perintah bootstrap harus idempoten: boleh dijalankan ulang.

**DO** pakai TTL pendek untuk leaf dan dokumentasikan konsekuensinya.
**DON'T** memakai Vault dev mode di luar lab.

Verifikasi:

```bash
vault status
vault secrets list
vault read secret/data/lab/demo
vault write pki/issue/lab-server common_name=localhost ttl=24h
```

---

## 6. Langkah 3 — Keycloak + Postgres

Service database:

- `postgres:16-alpine`;
- database/user `keycloak`;
- password dari env;
- health check `pg_isready`;
- volume persisten.

Service Keycloak:

- image dipin, mis. `quay.io/keycloak/keycloak:26.4`;
- `start-dev --http-port=8080`;
- bootstrap admin dari env;
- koneksi ke Postgres;
- health enabled;
- `depends_on` database sehat.

**DO** pahami bahwa bootstrap admin hanya berlaku saat boot pertama.
**DON'T** menganggap mengubah env akan merotasi admin yang sudah ada.

Verifikasi:

```bash
curl -fsS http://127.0.0.1:8080/realms/master | head
curl -fsS http://127.0.0.1:8080/realms/lab/.well-known/openid-configuration
```

---

## 7. Langkah 4 — menghubungkan ke aplikasi

Setelah ketiga bagian hidup:

1. Buat realm `lab`, client `go-api`, dan user uji.
2. Aktifkan authorization code + PKCE.
3. Arahkan verifier `pkg/jwt` ke discovery URL Keycloak.
4. Terbitkan sertifikat dari step-ca/Vault lalu inspeksi dengan
   `pki-inspect`.
5. Uji skenario negatif: token audience salah, cert expired, cert dari CA lain.

**DO** dokumentasikan URL, realm, client id, dan scope di README lab.
**DON'T** menaruh client secret di repo.

---

## 8. Langkah 5 — operasi lab

Perintah yang harus ada di README:

- start semua: `docker compose up -d`
- lihat status: `docker compose ps -a`
- lihat log bootstrap: `docker compose logs -f vault-init`
- stop: `docker compose down`
- reset total: `docker compose down -v`
- ganti port saat konflik: `KEYCLOAK_PORT=18080 docker compose up -d`

**DO** tulis troubleshooting untuk port bentrok, health check gagal, dan
Keycloak 503 saat migrasi.
**DON'T** menyembunyikan error bootstrap; biarkan service gagal terlihat.

---

## 9. Do / Don't ringkas

**DO**

- Pin versi image.
- Loopback-only ports.
- Env-overridable credentials.
- Health check + `depends_on` condition.
- Bootstrap idempoten.
- TTL pendek untuk leaf.
- Dokumentasikan batas lab.

**DON'T**

- `latest`, `0.0.0.0`, password produksi.
- Vault dev mode di luar lab.
- State yang tidak bisa dihapus.
- Klaim HA, HSM, audit, atau production PKI.

---

## 10. Definition of Done

- [ ] `docker compose config` valid.
- [ ] `docker compose up -d` menyalakan semua service tanpa error.
- [ ] `vault-init` selesai sukses dan idempoten.
- [ ] Sertifikat bisa diterbitkan dari step-ca dan Vault.
- [ ] Keycloak discovery bisa diakses.
- [ ] `pki-inspect` bisa memverifikasi leaf dari kedua CA.
- [ ] `down -v` mengembalikan lab ke kondisi bersih.
- [ ] README memuat start, verifikasi, reset, dan troubleshooting.

---

## 11. Failure mode yang sering terjadi

| Gejala | Penyebab umum |
|---|---|
| `address already in use` | Port dipakai proses lain; override env |
| step-ca restart terus | Root/intermediate belum selesai ditulis |
| Keycloak 503 | Migrasi database belum selesai |
| `vault-init` gagal | Vault belum healthy atau engine sudah aktif |
| TLS verify gagal ke step-ca | Root CA lab belum dipakai sebagai trust anchor |
| Data hilang setelah restart | Memakai Vault dev mode / volume belum ada |
