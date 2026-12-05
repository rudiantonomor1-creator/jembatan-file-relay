# Relay File — Jembatan Muse v2.0

Relay file adalah kanal perintah dial-out **kedua** Jembatan v2.0, khusus
perintah file/Shizuku. Relay layar Hermes (`hermes-relay-7zfv.onrender.com`)
SUDAH HIDUP dan TIDAK disentuh — relay ini terpisah (keputusan dua relay:
`DESAIN-V2.md` §4). Protokol lengkap: `DESAIN-V2.md` §5.2–§5.4.

- Python/aiohttp, plan Render Free, in-memory saja (tanpa database).
- HP dial-out WebSocket `wss://<file-relay>:443/ws-file` (header
  `Authorization: Bearer <token-UUID>`), lalu hello/hello_ack.
- VM bicara HTTPS ke relay; relay hanya meneruskan — TIDAK menjalankan
  perintah sendiri, TIDAK menyimpan isi file (hanya metadata hasil).
- Token dari env var `FILE_RELAY_TOKEN` (Secret di Render). **JANGAN tulis
  nilai token di file, repo, log, atau chat mana pun.**

## File

| File | Isi |
|---|---|
| `server.py` | Relay: `GET /ws-file`, `POST /command`, `GET /result`, `GET /status`, `POST /poll`, `POST /ack`, `GET /health` |
| `requirements.txt` | `aiohttp==3.14.5` (pin — terbukti deploy di Render, sama seperti relay Hermes) |
| `render.yaml` | Blueprint Render Free, service `jembatan-file-relay`, `FILE_RELAY_TOKEN` sebagai Secret |
| `README.md` | Dokumen ini |

## Deploy (dilakukan parent — butuh browser)

1. Buat repo GitHub baru (mis. `jembatan-file-relay`), unggah 3 file di atas
   (`server.py`, `requirements.txt`, `render.yaml`) + `README.md` ini.
   Pastikan TIDAK ADA file yang berisi nilai token.
2. Buat token UUID baru (di VM, jangan simpan di repo):
   `python3 -c "import uuid; print(uuid.uuid4())"` — salin hasilnya.
3. Di dashboard Render: **New + → Web Service → Build and deploy from a Git
   repository** → pilih repo → Render membaca `render.yaml` (Blueprint).
   Atau: **New + → Blueprint** → pilih repo → Apply.
4. Saat Render meminta env var, isi `FILE_RELAY_TOKEN` dengan UUID langkah 2,
   tandai **Secret**. Jangan isi nilai lain.
5. Tunggu deploy selesai; catat URL sebenarnya, mis.
   `https://jembatan-file-relay.onrender.com`. Tulis URL itu ke
   `RelayDefaults.kt` (`FILE_RELAY_URL`) + `README-V2.md` — JANGAN mengarang
   URL sebelum deploy.
6. Masukkan token yang SAMA ke kartu Relay di aplikasi Jembatan v2.0
   (pengaturan `file_relay_token`, prefs terenkripsi).
7. Keep-warm: Render Free tidur ~15 menit idle. Cron GET
   `https://<file-relay>.onrender.com/health` tiap 10 menit (tanpa auth).
   Cold start pertama sesudah tidur ~50 detik.

## Endpoint

Semua endpoint ber-auth memakai `Authorization: Bearer <token-UUID>`,
**kecuali** `GET /health`. Token salah → `401 {"ok": false,
"error": "unauthorized"}` tanpa info. Rate limit auth: 5 gagal / 60 detik →
IP diblokir 5 menit (429).

| Endpoint | Metode | Keterangan |
|---|---|---|
| `/health` | GET | Tanpa auth. `{"ok": true, "service": "jembatan-file-relay", "version": "2.1.0"}` — keep-warm + health check Render |
| `/command` | POST | VM kirim perintah. Body: `{"id", "kind": "act", "action", "params", "issued_at", "ttl_seconds": 600}` (tanpa `token` di body — token di header; body yang membawa `token` berbeda ditolak 401). Respons: `{"ok": true, "queued": true, "id": "<sama>", "forwarded": true/false}`. Bila HP tersambung WS, relay langsung meneruskan; bila tidak, perintah menunggu di antrean (TTL 10 menit). Aksi tak dikenal → 400 `unknown_action`. Perintah kedaluwarsa (`issued_at` + `ttl_seconds`) → 400 `expired`. `id` yang sama dalam 24 jam → `duplicate: true`, tidak diteruskan dua kali |
| `/result?id=<uuid>` | GET | `{"ok": true, "found": true, "result": {...}}` atau `{"ok": true, "found": false}` bila belum ada hasil |
| `/status?device=<id>` | GET | `{"ok": true, "connected": true/false, "device": "<id>", "last_seen": "<ISO-8601>", "pending_commands": 0, "ws_connected_since": "<ISO-8601>"}`. Device tidak dikenal → 404 `unknown_device` |
| `/poll` | POST | Fallback HP bila WS putus. Body: `{"device": "<id>", "token": "<token>"}`. Respons: `{"ok": true, "commands": [...], "expired": 0}` — konsumsi destruktif |
| `/ack` | POST | Fallback HP kirim hasil. Body: `{"device": "<id>", "token": "<token>", "results": [...]}`. Respons: `{"ok": true, "applied": N, "unknown": 0}` |
| `/ws-file` | WS | HP dial-out. Header Bearer. Sesudah tersambung HP kirim `{"type": "hello", "device", "app": "jembatan-muse-v2", "version": "2.1.0", "shizuku": {...}}`; relay jawab `{"type": "hello_ack", "ok": true, "server_time": "<ISO-8601>"}`. Token salah → WS ditutup code 4401. Perintah relay → HP: `{"type": "command", "id", "kind", "action", "params", "issued_at", "ttl_seconds", "token": "<token>"}`. Hasil HP → relay: `{"type": "result", "id", "command_id", "action", "status": "LOLOS|GAGAL|DITOLAK", "reason", "data", "executed_at"}` |

## Aksi yang diteruskan (24 — `DESAIN-V2.1.md` §5.4)

`ping`, `status`, `notify`, `shizuku_status`, `shizuku_whitelist`,
`shizuku_appops`, `shizuku_grant` (hanya `POST_NOTIFICATIONS`), `file_list`,
`file_stat`, `file_du`, `file_find`, `file_mkdir`, `file_move`, `file_delete`,
`file_rmdir` (v2.1, direktori kosong, wajib `confirm:true`),
`script` (v2.1, Live Executor), `shell` (v2.1, baca-saja),
`app_list`, `app_uninstall`, `app_disable`, `app_enable`, `app_install`,
`app_backup_apk`, `check_updates` (v2.1, kelola aplikasi + pemeriksa update).
Relay tidak memvalidasi jalur/perintah — itu tugas dispatcher HP
(`ShizukuShell.validateFilePath()` + `confirm: true` untuk `file_delete`/
`file_rmdir`/`app_uninstall`/`app_disable`/`app_install`, dan paket
dilindungi di `PROTECTED_PACKAGES`).

## Uji lokal

```bash
cd relay-file
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
FILE_RELAY_TOKEN=<token-uji-lokal> PORT=8767 .venv/bin/python server.py
```

Lalu (di terminal lain, token yang sama di env — jangan tulis di shell history
bila token produksi; token uji lokal boleh dibuat baru):

```bash
export T=<token-uji-lokal>
curl -s http://127.0.0.1:8767/health
# -> {"ok": true, "service": "jembatan-file-relay", "version": "2.1.0"}

curl -s -X POST http://127.0.0.1:8767/command -H 'Content-Type: application/json' \
  -d '{"id":"t1","action":"ping","params":{}}'
# -> 401 {"ok": false, "error": "unauthorized"}

curl -s -X POST http://127.0.0.1:8767/command -H "Authorization: Bearer $T" \
  -H 'Content-Type: application/json' \
  -d '{"id":"t1","action":"ping","params":{},"issued_at":"2026-12-05T10:00:00+07:00","ttl_seconds":600}'
# -> {"ok": true, "queued": true, "id": "t1", "forwarded": false} (tanpa HP)

curl -s "http://127.0.0.1:8767/result?id=t1" -H "Authorization: Bearer $T"
# -> {"ok": true, "found": false}

curl -s "http://127.0.0.1:8767/status" -H "Authorization: Bearer $T"
# -> {"ok": true, "connected": false, "device": null, "last_seen": ..., "pending_commands": 1, "ws_connected_since": null}
```

Simulasi HP: sambung WebSocket ke `ws://127.0.0.1:8767/ws-file` dengan header
Bearer, kirim hello → terima `hello_ack`, terima perintah `file_list`,
kirim `{"type": "result", ...}` → `GET /result?id=...` menjadi `found: true`.
Lihat `test_local.py` (skrip uji otomatis, memakai token uji acak).

## Keamanan / batas (jujur)

- Token dibandingkan HMAC constant-time; log tidak pernah memuat token atau
  isi file — hanya aksi, jalur, status, ukuran hasil.
- Restart relay menghapus antrean + hasil (in-memory, TTL 10 menit); perintah
  harus dikirim ulang dengan `id` baru. Dedup 24 jam di HP mencegah eksekusi
  ganda bila perintah lama ternyata sempat jalan.
- Satu HP dalam satu waktu; HP kedua menggantikan yang pertama.
- Render Free tidur ~15 menit idle — butuh keep-warm `GET /health` tiap
  10 menit; fallback polling HP (`/poll` + `/ack`) lambat (sampai 15 menit)
  bila WS putus.
- Relay TIDAK menyimpan isi file dan TIDAK bisa mengunduh isi file utuh ke VM
  (v2.0: list, metadata, pindah, hapus — lihat `DESAIN-V2.md` §14).
