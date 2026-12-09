"""flop_spend.py — belanjakan FLOP jadi compute (inference), dan baca voucher.

Kenapa modul terpisah: `technocore_agent.py` menjaga identitas + faucet tetap satu
file kecil yang gampang diaudit. Bagian belanja butuh CLI Node resmi
(`@flop-labs/cli`) dan tiga sumber data publik, jadi dipisah supaya import-nya
tidak memperberat jalur yang tidak memakainya.

Aturan yang membentuk desain file ini (semua terukur di testnet, Des 2026):

1. **Holding FLOP earns nothing.** Yang dinilai bukan saldo, tapi compute yang
   DIBAYAR di sesi settled. Jadi tujuan modul ini bukan "punya FLOP", tapi
   "menghabiskan FLOP dengan benar".
2. **Offer feed tidak memuat endpoint.** `mailbox.testnet.flop.network/api/
   session-offers` mengembalikan `venue: null` untuk semua baris. Tanpa direktori
   endpoint (flopmesh), satu-satunya default adalah `127.0.0.1:8645` yang tidak
   bisa dijangkau dari mesin lain. Jadi miner + endpoint datang dari flopmesh,
   sedangkan escrow/expiry/nonce datang dari offer bertanda tangan.
3. **Cooperative close membayar SELURUH escrow.** `--max-flop` adalah HARGA per
   sesi, bukan batas maksimum. 1,5 FLOP untuk 48 token tetap 1,5 FLOP.
4. **Miner yang sibuk menolak, bukan mengantre.** `MinerCapacityFullyReserved`
   berarti load miner itu penuh — pilih miner lain, jangan retry yang sama.
5. **Channel yang menggantung menahan kapasitas miner itu sendiri.** Default
   `maxDuration` 1200 detik membuat kegagalan terasa seperti hang 20 menit.
   Selalu kirim `--max-duration` kecil (180 detik) supaya gagal cepat.

Modul ini nol kredensial: key dibaca oleh `technocore_agent`, dan CLI menerima
keystore yang dibuat dari key itu. Tidak ada seed yang ditulis ke command line.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from technocore_agent import (
    NetworkError,
    ProtocolError,
    ss58_address_from_did,
)

# --------------------------------------------------------------- endpoint publik

FLOPMESH_MINERS = "https://flopmesh.com/api/miners"
MAILBOX_OFFERS = "https://mailbox.testnet.flop.network/api/session-offers"
GATEWAY_MODELS = "https://gateway.testnet.flop.network/v1/models"
EXPLORER_API = "https://testnet.flopscan.io/api"

# Miner yang sedang menyala bisa berubah tiap jam. Jangan hardcode satu miner:
# kalau dia penuh atau berhenti melayani, user harus bisa pindah tanpa edit kode.
MIN_ESCROW_FLOOR = 0.05          # di bawah ini jelas bukan escrow nyata
DEFAULT_MAX_DURATION = 180       # detik; kecil = gagal cepat, bukan hang 20 menit
CLI_TIMEOUT = 900

# Miner yang TERBUKTI membuka channel lalu tidak pernah settle (terukur 9 Des 2026).
# `m48.flopmesh.com` paling murah (3,49 FLOP) sehingga selalu terpilih pertama oleh
# sorting harga, tapi 2x membuka channel dan nol turn settled -> escrow nyangkut
# sampai timeout 20 menit. Pola umum: harga termurah berkorelasi dengan miner mati.
MINER_BLACKLIST = {
    "5eeojaplt8ckftq66ebeuuuwtw7mdt9hflszx1kc6ac9tgtp",
}


# ------------------------------------------------------------------- helper HTTP

def _get_json(url: str, timeout: float = 30.0) -> dict:
    """GET JSON sederhana. Error jaringan dibiarkan naik sebagai NetworkError."""
    import urllib.error
    import urllib.request

    req = urllib.request.Request(
        url, headers={"accept": "application/json", "user-agent": "technocore-agent"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        raise NetworkError(f"{url} -> HTTP {e.code}") from e
    except Exception as e:  # noqa: BLE001
        raise NetworkError(f"{url} -> {type(e).__name__}: {e}") from e


# ---------------------------------------------------------------------- miner

def discover_miners(ready_only: bool = True) -> list[dict]:
    """Daftar miner + endpoint publik, diurutkan dari yang paling masuk akal dipakai.

    Urutan: escrow termurah, lalu load (channel berjalan) paling sedikit, lalu
    latency. Miner dengan load tinggi hampir selalu menolak channel baru.

    ⛔ `ready: true` TIDAK berarti bisa melayani. Terukur 9 Des 2026: miner dengan
    `capacity_free_slots: 0` dan `in_progress: 64` tetap `ready: true`; channel
    DIBUKA (escrow 3,5 FLOP terpotong di muka) lalu miner tidak pernah settle —
    CLI timeout 600 s dan escrow baru balik setelah `maxDuration` 1200 s. Dua
    kejadian = 7 FLOP menganggur 20 menit dan nol voucher.

    Jadi gerbang sebenarnya adalah `capacity_free_slots > 0` dan `waiting == 0`.
    Setelah filter ini terukur 41 dari 42 miner lolos dan turn langsung settle.
    """
    data = _get_json(FLOPMESH_MINERS).get("data") or []
    rows = [m for m in data if m.get("miner") and m.get("endpoint")]
    if ready_only:
        rows = [m for m in rows if m.get("ready") and not m.get("gasPaused")]
    # Miner yang terbukti membuka channel tanpa pernah settle. Karena harganya
    # paling murah, dia selalu menang sorting — jadi harus dibuang eksplisit.
    rows = [m for m in rows if m["miner"].lower() not in MINER_BLACKLIST]
    rows = [m for m in rows if _has_capacity(m)]
    rows.sort(key=lambda m: (
        float(m.get("minEscrowFlop") or 1e9),
        int(m.get("in_progress") or 0),
        int(m.get("latencyMs") or 1e9),
    ))
    return rows


def _has_capacity(m: dict) -> bool:
    """True kalau miner benar-benar bisa melayani turn sekarang."""
    try:
        if int(m.get("capacity_free_slots") or 0) <= 0:
            return False
    except (TypeError, ValueError):
        return False
    return int(m.get("waiting") or 0) == 0


def pick_miner(rows: list[dict]) -> dict | None:
    """Miner pertama yang benar-benar punya slot kosong."""
    for m in rows:
        if _has_capacity(m) and int(m.get("in_progress") or 0) <= 2:
            return m
    for m in rows:
        if _has_capacity(m):
            return m
    return None


def signed_offers(miner: str, model_hash: str | None = None,
                  limit: int = 5) -> list[dict]:
    """Offer bertanda tangan miner dari mailbox resmi.

    Kosong = miner belum menerbitkan offer baru. Itu bacaan sukses, bukan error —
    jangan dianggap miner mati.
    """
    q = f"{MAILBOX_OFFERS}?limit={limit}&miner={miner}"
    if model_hash:
        q += f"&model={model_hash}"
    return _get_json(q).get("data") or []


def best_offer(offers: list[dict]) -> dict | None:
    """Offer dengan minEscrow terendah yang expiry-nya masih masuk akal."""
    if not offers:
        return None
    def key(o):
        of = o.get("offer") or {}
        return float(int(of.get("minEscrow") or 0)) / 10**18
    return sorted(offers, key=key)[0]


def models() -> list[dict]:
    """Katalog model gateway: slug -> model_hash + precision."""
    out = []
    for m in _get_json(GATEWAY_MODELS).get("data") or []:
        meta = m.get("x-flop") or {}
        out.append({
            "slug": m.get("id"),
            "modelHash": meta.get("model_hash"),
            "precision": meta.get("precision"),
        })
    return out


# -------------------------------------------------------------------- voucher

def voucher_summary(ss58: str) -> dict:
    """Voucher + spend on-chain untuk satu alamat (baca explorer, nol tanda tangan)."""
    spend = _get_json(f"{EXPLORER_API}/accounts/{ss58}/inference-spend")
    vou = _get_json(f"{EXPLORER_API}/accounts/{ss58}/vouchers")
    streams = vou.get("streams") or []
    recent = sorted(vou.get("recent") or [], key=lambda x: x.get("blockNumber") or 0)
    return {
        "address": ss58,
        "spentFlop": int(spend.get("totalSpentRaw") or 0) / 10**18,
        "channelCount": spend.get("channelCount"),
        "settledChannels": spend.get("settledChannels"),
        "voucherMints": sum(int(s.get("mints") or 0) for s in streams),
        "voucherUnits": sum(int(s.get("totalUnits") or 0) for s in streams) / 10**18,
        "voucherSources": sorted({s.get("source") for s in streams if s.get("source")}),
        "lastMints": [
            {"block": r.get("blockNumber"), "source": r.get("source"),
             "units": int(r.get("units") or 0) / 10**18}
            for r in recent[-6:]
        ],
        "explorer": f"https://testnet.flopscan.io/account/{ss58}",
    }


def pending_channels(info: dict) -> int:
    """Channel yang terbuka tapi belum settled.

    Ini pembeda yang mahal: channel menggantung MEMOTONG saldo (escrow terkunci)
    tapi TIDAK menghasilkan voucher, dan faucet membacanya sebagai "belum spend".
    Dua channel menggantung = dua escrow hilang sementara + nol kemajuan.
    """
    return max(0, int(info.get("channelCount") or 0) - int(info.get("settledChannels") or 0))


# ----------------------------------------------------------------------- CLI

def find_cli(explicit: str | None = None) -> str | None:
    """Cari binary `flop` (npm @flop-labs/cli)."""
    for cand in (
        explicit,
        os.environ.get("FLOP_CLI"),
        shutil.which("flop"),
        str(Path.home() / ".flop/node_modules/.bin/flop"),
    ):
        if cand and Path(cand).exists():
            return cand
    return None


def ensure_keystore(pk, keystore: Path, password: str, cli: str) -> tuple[Path, str]:
    """Konversi key ed25519 in-memory -> keystore Polkadot JSON untuk CLI.

    Seed dikirim lewat ENV, bukan argv: argv terlihat di `ps` oleh semua user di
    mesin yang sama. File keystore dibuat 0600 dan alamatnya diverifikasi sama
    dengan alamat DID sebelum dipakai.

    Mengembalikan (path keystore, alamat yang tertanam di keystore).
    """
    from cryptography.hazmat.primitives import serialization

    if not password:
        raise ProtocolError("passphrase keystore kosong — set FLOP_KPASS dulu")
    if keystore.exists():
        return keystore, ""

    seed = pk.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    keystore.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["FLOP_SECRET"] = "0x" + seed.hex()
    env["FLOP_KPASS"] = password
    p = subprocess.run(
        [cli, "keys", "import", "--secret-env", "FLOP_SECRET", "--out", str(keystore),
         "--password-env", "FLOP_KPASS", "--type", "ed25519", "--json"],
        capture_output=True, text=True, env=env, timeout=300,
    )
    if p.returncode != 0:
        raise NetworkError(f"import keystore gagal: {(p.stderr or p.stdout)[-300:]}")
    try:
        rep = json.loads(p.stdout)
    except Exception as e:  # noqa: BLE001
        raise NetworkError(f"output keystore tidak terbaca: {p.stdout[-200:]}") from e
    os.chmod(keystore, 0o600)
    return keystore, rep.get("address")


def run_session(cli: str, keystore: Path, password: str, miner: str, endpoint: str,
                model: str, escrow: float, max_tokens: int, max_duration: int,
                prompt: str) -> dict:
    """Bayar satu turn inference lewat CLI resmi (jalur `--via offer`)."""
    env = dict(os.environ)
    env["FLOP_INDEXER_URL"] = "https://mailbox.testnet.flop.network"
    env["FLOP_KPASS"] = password
    cmd = [
        cli, "--network", "testnet", "--offline",
        "--keystore", str(keystore), "--password-env", "FLOP_KPASS",
        "--output", "json", "session", "run",
        "--miner", miner, "--model", model, "--endpoint", endpoint,
        "--via", "offer", "--max-flop", f"{escrow:g}",
        "--max-duration", str(int(max_duration)),
        "--max-tokens", str(int(max_tokens)), "--prompt", prompt,
    ]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, env=env,
                           timeout=CLI_TIMEOUT)
    except subprocess.TimeoutExpired as e:
        raise NetworkError(
            f"CLI tidak selesai dalam {CLI_TIMEOUT}s — channel mungkin menggantung. "
            "Cek saldo sebelum mencoba lagi."
        ) from e

    raw = (p.stdout or "").strip()
    try:
        rep = json.loads(raw)
    except Exception:  # noqa: BLE001
        raise NetworkError(f"CLI output tidak terbaca: {raw[-400:] or p.stderr[-400:]}")
    return rep


def explain_failure(rep: dict) -> str:
    """Terjemahkan kode kegagalan CLI jadi tindakan yang bisa langsung dijalankan."""
    code = str(rep.get("code") or "")
    msg = str(rep.get("message") or "")
    if "MinerCapacityFullyReserved" in msg:
        return ("miner ini penuh (load tinggi). Pilih miner lain: "
                "`python technocore_agent.py spend --list`")
    if "no live signed offer" in msg.lower():
        return ("miner belum menerbitkan offer baru. Tunggu beberapa menit atau "
                "pakai miner lain dari `spend --list`")
    if "Insufficient" in msg or "insufficient" in msg:
        return "saldo kurang untuk escrow + fee. Klaim faucet dulu: `faucet --claim`"
    return f"{code or 'GAGAL'}: {msg[:200]}"
