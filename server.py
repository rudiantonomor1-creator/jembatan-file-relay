# Jembatan Muse v2.0 — relay file (Python/aiohttp, Render Free, dial-out)
# Target: TECNO POVA 6, Android 15 (API 35). Relay file BARU, terpisah dari
# relay layar Hermes (https://hermes-relay-7zfv.onrender.com — JANGAN diubah).
# Desain: ~/workspace/jembatan-muse-v2/DESAIN-V2.md §4 (dua relay) + §5.2
# (protokol file) + §5.4 (14 aksi). Relay ini HANYA meneruskan perintah VM->HP
# dan hasil HP->VM; TIDAK menjalankan perintah sendiri, TIDAK menyimpan isi
# file (hanya metadata hasil), TIDAK ada subprocess/shell/eval, TIDAK ada
# panggilan HTTP keluar. Token dari env var FILE_RELAY_TOKEN (Secret Render)
# — JANGAN hardcode, JANGAN tulis nilainya di file/log/chat mana pun.
# TLS diakhiri proxy Render; relay melayani HTTP polos (jangan set sertifikat).

import asyncio
import hashlib
import hmac
import json
import logging
import os
import time
import uuid
from datetime import datetime, timezone

import aiohttp
from aiohttp import web

logger = logging.getLogger("jembatan-file-relay")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)

SERVICE = "jembatan-file-relay"
VERSION = "2.1.0"

# DESAIN-V2.md §5.2: antrean + hasil di memori, TTL 10 menit.
COMMAND_TTL_SECONDS = 600
# DESAIN-V2.md §3.4/§5.2: dedup 24 jam (di HP); relay juga mengingat id yang
# pernah dilihat 24 jam supaya perintah yang sama tidak diteruskan dua kali.
DEDUP_SECONDS = 24 * 3600
# DESAIN-V2.md §5.2: ttl_seconds default perintah 600 detik.
DEFAULT_CMD_TTL_SECONDS = 600
# Batas ukuran hasil yang disimpan (metadata saja; bukan isi file).
MAX_RESULT_BYTES = 256 * 1024

# DESAIN-V2.1.md §5.4: 24 aksi yang dikenal dispatcher file — hanya ini yang
# diteruskan relay. Aksi lain ditolak di /command (400 unknown_action);
# dispatcher HP juga menolak aksi tak dikenal dengan GAGAL.
# v2.0: 14 aksi. v2.1: +10 (file_rmdir + script/shell/app_list/app_uninstall/
# app_disable/app_enable/app_install/app_backup_apk/check_updates) — gabung inti
# 5 aplikasi Fase A + Live Executor "Jembatan Script". CATATAN DEPLOY: file ini
# HANYA sumber di workspace — Render TIDAK berubah sampai redeploy manual (DESAIN-V2.1.md §9).
ALLOWED_ACTIONS = frozenset({
    "ping", "status", "notify",
    "shizuku_status", "shizuku_whitelist", "shizuku_appops", "shizuku_grant",
    "file_list", "file_stat", "file_du", "file_find",
    "file_mkdir", "file_move", "file_delete", "file_rmdir",
    "script", "shell",
    "app_list", "app_uninstall", "app_disable", "app_enable",
    "app_install", "app_backup_apk", "check_updates",
})

TOKEN = os.environ.get("FILE_RELAY_TOKEN") or ""
if not TOKEN:
    raise SystemExit(
        "FILE_RELAY_TOKEN belum diisi (env var, Secret di Render). "
        "Relay menolak jalan tanpa token — jangan hardcode token di file."
    )


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(value):
    """Parse ISO-8601 ke epoch; gagal -> None (bukan crash)."""
    if not isinstance(value, str) or not value:
        return None
    try:
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


def _tokens_equal(token, expected) -> bool:
    """Perbandingan HMAC constant-time; aman untuk input non-ASCII (pola
    relay Hermes: encode UTF-8, tidak pernah raise)."""
    if not isinstance(token, str) or not isinstance(expected, str):
        return False
    try:
        a = token.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        a = token.encode("utf-8", "replace")
    try:
        b = expected.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        b = expected.encode("utf-8", "replace")
    return hmac.compare_digest(a, b)


def _bearer_token(request: web.Request) -> str:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[len("Bearer "):].strip()
    return ""


def _safe_log_command(cmd: dict) -> str:
    """Satu baris log perintah: aksi + jalur saja. TIDAK PERNAH token,
    TIDAK PERNAH isi file (DESAIN-V2.md §4.2/§5.2)."""
    params = cmd.get("params") if isinstance(cmd.get("params"), dict) else {}
    path = params.get("path") or params.get("src") or ""
    return "action=%s path=%s id=%s" % (cmd.get("action"), path, cmd.get("id"))


# ── Rate limit auth (pola relay Hermes: 5 gagal / 60 dtk -> blokir 5 mnt) ──
_AUTH_MAX_ATTEMPTS = 5
_AUTH_WINDOW_SECONDS = 60
_AUTH_BLOCK_SECONDS = 300
_auth_failures: dict[str, list[float]] = {}
_auth_blocked: dict[str, float] = {}


def _auth_is_blocked(ip: str) -> bool:
    now = time.monotonic()
    until = _auth_blocked.get(ip)
    if until is not None:
        if now < until:
            return True
        del _auth_blocked[ip]
    cutoff = now - _AUTH_WINDOW_SECONDS
    kept = [t for t in _auth_failures.get(ip, []) if t > cutoff]
    if kept:
        _auth_failures[ip] = kept
    else:
        _auth_failures.pop(ip, None)
    return False


def _auth_record_failure(ip: str) -> None:
    now = time.monotonic()
    stamps = [t for t in _auth_failures.get(ip, []) if t > now - _AUTH_WINDOW_SECONDS]
    stamps.append(now)
    _auth_failures[ip] = stamps
    if len(stamps) >= _AUTH_MAX_ATTEMPTS:
        _auth_blocked[ip] = now + _AUTH_BLOCK_SECONDS
        _auth_failures.pop(ip, None)
        logger.warning("IP %s diblokir %ds setelah %d gagal auth",
                       ip, _AUTH_BLOCK_SECONDS, _AUTH_MAX_ATTEMPTS)


def _unauthorized():
    # 401 tanpa info (DESAIN-V2.md §5.2).
    return web.json_response({"ok": False, "error": "unauthorized"}, status=401)


def _require_auth(request: web.Request):
    """None bila auth lolos; respons 401/429 bila tidak. Token TIDAK PERNAH
    ditulis ke log (bahkan prefix-nya)."""
    ip = request.remote or "unknown"
    if _auth_is_blocked(ip):
        return web.json_response(
            {"ok": False, "error": "too_many_attempts"}, status=429)
    if not _tokens_equal(_bearer_token(request), TOKEN):
        _auth_record_failure(ip)
        logger.warning("Auth HTTP ditolak dari %s", ip)
        return _unauthorized()
    return None


class RelayState:
    """Satu HP dalam satu waktu (pola relay Hermes). Semua di memori."""

    def __init__(self):
        self.phone_ws: web.WebSocketResponse | None = None
        self.device: str | None = None
        self.ws_connected_since: str | None = None
        self.last_seen: str | None = None
        self.shizuku: dict | None = None
        # id -> {"command": dict, "queued_at": float, "delivered_ws": bool}
        self.queue: dict[str, dict] = {}
        # id -> {"result": dict, "stored_at": float}
        self.results: dict[str, dict] = {}
        # id -> first-seen epoch (dedup 24 jam)
        self.seen_ids: dict[str, float] = {}
        self.lock = asyncio.Lock()

    def _sweep_locked(self):
        now = time.monotonic()
        for cid in [c for c, e in self.queue.items()
                    if now - e["queued_at"] > COMMAND_TTL_SECONDS]:
            del self.queue[cid]
            logger.info("Perintah kedaluwarsa di antrean id=%s", cid)
        for cid in [c for c, e in self.results.items()
                    if now - e["stored_at"] > COMMAND_TTL_SECONDS]:
            del self.results[cid]
        for cid in [c for c, t in self.seen_ids.items()
                    if now - t > DEDUP_SECONDS]:
            del self.seen_ids[cid]

    def is_expired(self, cmd: dict) -> bool:
        """Perintah dengan issued_at lebih tua dari ttl_seconds dibuang
        (DESAIN-V2.md §3.4: GAGAL 'kedaluwarsa')."""
        issued = _parse_iso(cmd.get("issued_at"))
        if issued is None:
            return False
        ttl = cmd.get("ttl_seconds")
        try:
            ttl = int(ttl)
        except (TypeError, ValueError):
            ttl = DEFAULT_CMD_TTL_SECONDS
        return (time.time() - issued) > ttl


STATE = RelayState()


async def _sweeper():
    while True:
        await asyncio.sleep(60)
        async with STATE.lock:
            STATE._sweep_locked()


# ── WebSocket HP -> relay (dial-out) ─────────────────────────────────────────

async def websocket_handler(request: web.Request) -> web.WebSocketResponse:
    ip = request.remote or "unknown"
    if _auth_is_blocked(ip):
        raise web.HTTPTooManyRequests(
            text="Too many failed authentication attempts. Try again later.")
    if not _tokens_equal(_bearer_token(request), TOKEN):
        _auth_record_failure(ip)
        logger.warning("WS HP ditolak — token salah dari %s", ip)
        # DESAIN-V2.md §5.2: token salah -> tutup WS code 4401, tanpa info.
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.close(code=4401, message=b"unauthorized")
        return ws

    ws = web.WebSocketResponse(heartbeat=15.0)
    await ws.prepare(request)

    async with STATE.lock:
        old = STATE.phone_ws
        if old is not None and not old.closed:
            logger.info("Menggantikan koneksi HP sebelumnya")
            STATE.phone_ws = None
        STATE.phone_ws = ws
        STATE.ws_connected_since = _now_iso()
        STATE.last_seen = _now_iso()
    if old is not None and not old.closed:
        await old.close(code=aiohttp.WSCloseCode.GOING_AWAY, message=b"replaced")

    logger.info("HP tersambung WS dari %s", ip)
    try:
        async for msg in ws:
            if msg.type == aiohttp.WSMsgType.TEXT:
                await _on_phone_message(msg.data)
            elif msg.type == aiohttp.WSMsgType.ERROR:
                logger.error("Galat WS HP: %s", ws.exception())
                break
    finally:
        async with STATE.lock:
            if STATE.phone_ws is ws:
                STATE.phone_ws = None
                STATE.ws_connected_since = None
                STATE.last_seen = _now_iso()
        logger.info("HP putus WS")
    return ws


async def _on_phone_message(raw: str) -> None:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("Pesan HP bukan JSON (%d karakter)", len(raw))
        return
    if not isinstance(data, dict):
        logger.warning("Pesan HP bukan objek JSON (%s)", type(data).__name__)
        return

    msg_type = data.get("type")
    if msg_type == "hello":
        # DESAIN-V2.md §5.2: hello HP -> hello_ack relay.
        async with STATE.lock:
            STATE.device = data.get("device") or STATE.device
            STATE.shizuku = data.get("shizuku") if isinstance(
                data.get("shizuku"), dict) else STATE.shizuku
            STATE.last_seen = _now_iso()
            ws = STATE.phone_ws
        logger.info("Hello dari device=%s app=%s version=%s",
                    data.get("device"), data.get("app"), data.get("version"))
        if ws is not None and not ws.closed:
            await ws.send_json({"type": "hello_ack", "ok": True,
                                "server_time": _now_iso()})
        return

    if msg_type == "result":
        cid = data.get("id") or data.get("command_id")
        if not cid:
            logger.warning("Hasil HP tanpa id (%d karakter)", len(raw))
            return
        # Simpan hasil (metadata saja; relay tidak pernah menyimpan isi file).
        if len(raw.encode("utf-8")) > MAX_RESULT_BYTES:
            logger.warning("Hasil id=%s melebihi batas %d byte — ditolak",
                           cid, MAX_RESULT_BYTES)
            return
        async with STATE.lock:
            STATE.results[str(cid)] = {"result": data, "stored_at": time.monotonic()}
            STATE.queue.pop(str(cid), None)
            STATE.last_seen = _now_iso()
        logger.info("Hasil id=%s action=%s status=%s (%d byte)",
                    cid, data.get("action"), data.get("status"),
                    len(raw.encode("utf-8")))
        return

    logger.warning("Pesan HP tipe tak dikenal: %s", msg_type)


async def _forward_to_phone(cmd: dict) -> bool:
    """Teruskan perintah ke HP lewat WS; True bila terkirim. Perintah yang
    terkirim lewat WS dikeluarkan dari antrean /poll supaya tidak dieksekusi
    dua kali saat WS pulih (gerbang TTL + dedup yang sama, §5.2)."""
    async with STATE.lock:
        ws = STATE.phone_ws
        entry = STATE.queue.get(str(cmd["id"]))
    if ws is None or ws.closed:
        return False
    try:
        # DESAIN-V2.md §5.2: body perintah membawa "token" yang HARUS sama
        # dengan Bearer WS (HP memeriksa keduanya).
        await ws.send_json({"type": "command", **cmd, "token": TOKEN})
    except Exception as exc:  # noqa: BLE001 — kirim gagal = perintah tetap antre
        logger.error("Gagal kirim perintah ke HP id=%s: %s", cmd.get("id"), exc)
        return False
    async with STATE.lock:
        if entry is not None:
            entry["delivered_ws"] = True
            STATE.queue.pop(str(cmd["id"]), None)
        STATE.last_seen = _now_iso()
    logger.info("Perintah diteruskan via WS: %s", _safe_log_command(cmd))
    return True


# ── HTTP VM -> relay ─────────────────────────────────────────────────────────

async def health_handler(request: web.Request) -> web.Response:
    # Tanpa auth — untuk keep-warm cron + health check Render (§5.2).
    return web.json_response({"ok": True, "service": SERVICE, "version": VERSION})


async def command_handler(request: web.Request) -> web.Response:
    denied = _require_auth(request)
    if denied is not None:
        return denied
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"ok": False, "error": "invalid_json"}, status=400)
    if not isinstance(body, dict):
        return web.json_response({"ok": False, "error": "invalid_json"}, status=400)

    # Token di body HARUS sama dengan Bearer WS (relay memeriksa keduanya;
    # bila berbeda -> perintah dibuang + dicatat tanpa nilai token — §5.2).
    if "token" in body and not _tokens_equal(str(body.get("token") or ""), TOKEN):
        logger.warning("Perintah dibuang — token body != Bearer (id=%s)",
                       body.get("id"))
        return web.json_response({"ok": False, "error": "token_mismatch"},
                                 status=401)

    action = body.get("action")
    if action not in ALLOWED_ACTIONS:
        return web.json_response(
            {"ok": False, "error": "unknown_action", "action": action}, status=400)

    cmd_id = str(body.get("id") or uuid.uuid4())
    cmd = {
        "type": "command",
        "id": cmd_id,
        "kind": body.get("kind") or "act",
        "action": action,
        "params": body.get("params") if isinstance(body.get("params"), dict) else {},
        "issued_at": body.get("issued_at") or _now_iso(),
        "ttl_seconds": body.get("ttl_seconds") or DEFAULT_CMD_TTL_SECONDS,
    }
    try:
        cmd["ttl_seconds"] = int(cmd["ttl_seconds"])
    except (TypeError, ValueError):
        cmd["ttl_seconds"] = DEFAULT_CMD_TTL_SECONDS

    async with STATE.lock:
        STATE._sweep_locked()
        if cmd_id in STATE.seen_ids:
            # Dedup 24 jam: id sama tidak diteruskan dua kali.
            logger.info("Perintah duplikat ditolak (dedup 24 jam) id=%s", cmd_id)
            return web.json_response({"ok": True, "queued": True, "id": cmd_id,
                                      "duplicate": True})
        if STATE.is_expired(cmd):
            return web.json_response({"ok": False, "error": "expired", "id": cmd_id},
                                     status=400)
        STATE.seen_ids[cmd_id] = time.monotonic()
        STATE.queue[cmd_id] = {"command": cmd, "queued_at": time.monotonic(),
                               "delivered_ws": False}
    logger.info("Perintah antre: %s", _safe_log_command(cmd))
    forwarded = await _forward_to_phone(cmd)
    return web.json_response({"ok": True, "queued": True, "id": cmd_id,
                              "forwarded": forwarded})


async def result_handler(request: web.Request) -> web.Response:
    denied = _require_auth(request)
    if denied is not None:
        return denied
    cmd_id = request.query.get("id", "")
    if not cmd_id:
        return web.json_response({"ok": False, "error": "missing_id"}, status=400)
    async with STATE.lock:
        STATE._sweep_locked()
        entry = STATE.results.get(cmd_id)
    if entry is None:
        return web.json_response({"ok": True, "found": False})
    return web.json_response({"ok": True, "found": True, "result": entry["result"]})


async def status_handler(request: web.Request) -> web.Response:
    denied = _require_auth(request)
    if denied is not None:
        return denied
    device_q = request.query.get("device")
    async with STATE.lock:
        connected = STATE.phone_ws is not None and not STATE.phone_ws.closed
        device = STATE.device
        last_seen = STATE.last_seen
        since = STATE.ws_connected_since
        pending = len(STATE.queue)
    if device_q and device and device_q != device:
        # Device tidak dikenal -> 404 (§5.2).
        return web.json_response({"ok": False, "error": "unknown_device"},
                                 status=404)
    return web.json_response({
        "ok": True,
        "connected": connected,
        "device": device_q or device,
        "last_seen": last_seen,
        "pending_commands": pending,
        "ws_connected_since": since,
    })


async def poll_handler(request: web.Request) -> web.Response:
    """Fallback polling HP bila WS putus (pola pollQueue P-3, §5.2).
    Konsumsi destruktif: perintah yang sudah diambil tidak dikembalikan lagi."""
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"ok": False, "error": "invalid_json"}, status=400)
    if not isinstance(body, dict):
        return web.json_response({"ok": False, "error": "invalid_json"}, status=400)
    # Token lewat body (pola P-3) — dibandingkan HMAC constant-time.
    if not _tokens_equal(str(body.get("token") or ""), TOKEN):
        _auth_record_failure(request.remote or "unknown")
        logger.warning("Auth /poll ditolak")
        return _unauthorized()
    device = body.get("device")
    async with STATE.lock:
        STATE._sweep_locked()
        now = time.time()
        commands, expired = [], 0
        for cid in list(STATE.queue):
            entry = STATE.queue.pop(cid)
            cmd = entry["command"]
            if STATE.is_expired(cmd):
                expired += 1
                continue
            # Token disertakan di body perintah (pola yang sama seperti WS,
            # §5.2: HP memeriksa token body == Bearer).
            commands.append({**cmd, "token": TOKEN})
        if device:
            STATE.device = device
        STATE.last_seen = _now_iso()
    logger.info("/poll device=%s -> %d perintah, %d kedaluwarsa",
                device, len(commands), expired)
    return web.json_response({"ok": True, "commands": commands, "expired": expired})


async def ack_handler(request: web.Request) -> web.Response:
    """HP mengirim hasil lewat polling (pasangan /poll)."""
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"ok": False, "error": "invalid_json"}, status=400)
    if not isinstance(body, dict):
        return web.json_response({"ok": False, "error": "invalid_json"}, status=400)
    if not _tokens_equal(str(body.get("token") or ""), TOKEN):
        _auth_record_failure(request.remote or "unknown")
        logger.warning("Auth /ack ditolak")
        return _unauthorized()
    results = body.get("results")
    if not isinstance(results, list):
        return web.json_response({"ok": False, "error": "invalid_results"},
                                 status=400)
    applied, unknown = 0, 0
    async with STATE.lock:
        for res in results:
            if not isinstance(res, dict):
                continue
            cid = res.get("id") or res.get("command_id")
            if not cid:
                continue
            cid = str(cid)
            if cid not in STATE.seen_ids:
                unknown += 1
            STATE.results[cid] = {"result": res, "stored_at": time.monotonic()}
            STATE.queue.pop(cid, None)
            applied += 1
        STATE.last_seen = _now_iso()
    logger.info("/ack device=%s -> applied=%d unknown=%d",
                body.get("device"), applied, unknown)
    return web.json_response({"ok": True, "applied": applied, "unknown": unknown})


def create_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/ws-file", websocket_handler)
    app.router.add_get("/health", health_handler)
    app.router.add_post("/command", command_handler)
    app.router.add_get("/result", result_handler)
    app.router.add_get("/status", status_handler)
    app.router.add_post("/poll", poll_handler)
    app.router.add_post("/ack", ack_handler)
    return app


async def _main():
    app = create_app()
    asyncio.ensure_future(_sweeper())
    runner = web.AppRunner(app)
    await runner.setup()
    port = int(os.environ.get("PORT", "8767"))
    site = web.TCPSite(runner, "0.0.0.0", port)
    await site.start()
    logger.info("%s v%s mendengarkan di 0.0.0.0:%d (TLS diakhiri proxy Render)",
                SERVICE, VERSION, port)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(_main())
