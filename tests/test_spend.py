"""Spend tests — miner discovery, offer parsing, and failure translation.

Everything here is offline: no HTTP, no CLI, no identity. The point is to lock
the two rules that cost real FLOP in the field:

1. `--max-flop` is the PRICE of a session (cooperative close pays the whole
   escrow), so the code must never silently round it up or pick a bigger offer.
2. A miner that reports `MinerCapacityFullyReserved` must produce an actionable
   instruction (switch miner), not a retry of the same miner.
"""
import pytest

import flop_spend as fs


# --- miner discovery -------------------------------------------------------

MINERS = {
    "data": [
        {"miner": "AAA", "endpoint": "https://a", "ready": True, "gasPaused": False,
         "minEscrowFlop": "3.5", "in_progress": 5, "latencyMs": 100},
        {"miner": "BBB", "endpoint": "https://b", "ready": True, "gasPaused": False,
         "minEscrowFlop": "1.5", "in_progress": 1, "latencyMs": 900},
        {"miner": "CCC", "endpoint": "https://c", "ready": True, "gasPaused": False,
         "minEscrowFlop": "1.5", "in_progress": 0, "latencyMs": 400},
        {"miner": "DDD", "endpoint": "https://d", "ready": False, "gasPaused": False,
         "minEscrowFlop": "0.5", "in_progress": 0, "latencyMs": 50},
        {"miner": "EEE", "endpoint": "https://e", "ready": True, "gasPaused": True,
         "minEscrowFlop": "0.5", "in_progress": 0, "latencyMs": 50},
        {"miner": "FFF", "endpoint": None, "ready": True, "gasPaused": False,
         "minEscrowFlop": "0.5", "in_progress": 0, "latencyMs": 50},
    ]
}


def test_discover_sorts_by_escrow_then_load(monkeypatch):
    monkeypatch.setattr(fs, "_get_json", lambda url, timeout=30.0: MINERS)
    rows = fs.discover_miners()
    # DDD (not ready), EEE (gas paused), FFF (no endpoint) must be dropped.
    assert [m["miner"] for m in rows] == ["CCC", "BBB", "AAA"]


def test_discover_ready_only_false_keeps_unready(monkeypatch):
    monkeypatch.setattr(fs, "_get_json", lambda url, timeout=30.0: MINERS)
    rows = fs.discover_miners(ready_only=False)
    assert "DDD" in [m["miner"] for m in rows]


def test_pick_miner_prefers_low_load(monkeypatch):
    monkeypatch.setattr(fs, "_get_json", lambda url, timeout=30.0: MINERS)
    rows = fs.discover_miners()
    # Cheapest is CCC (load 0) — never the busy AAA.
    assert fs.pick_miner(rows)["miner"] == "CCC"


def test_pick_miner_falls_back_when_all_busy():
    rows = [{"miner": "AAA", "in_progress": 9}, {"miner": "BBB", "in_progress": 7}]
    assert fs.pick_miner(rows)["miner"] == "AAA"


def test_pick_miner_empty():
    assert fs.pick_miner([]) is None


# --- offers ---------------------------------------------------------------

def _offer(miner, escrow_flop, expiry=1000, nonce="1"):
    return {
        "offer": {"miner": miner, "minEscrow": str(int(escrow_flop * 10**18)),
                  "expiry": str(expiry), "nonce": nonce, "precision": "2"},
        "minerSignature": "0x" + "ab" * 64,
    }


def test_best_offer_picks_cheapest():
    offers = [_offer("A", 3.5), _offer("A", 1.5), _offer("A", 2.0)]
    best = fs.best_offer(offers)
    assert int(best["offer"]["minEscrow"]) / 10**18 == 1.5


def test_best_offer_empty_is_none():
    assert fs.best_offer([]) is None


def test_signed_offers_builds_query(monkeypatch):
    seen = {}

    def fake(url, timeout=30.0):
        seen["url"] = url
        return {"data": [_offer("A", 1.5)]}

    monkeypatch.setattr(fs, "_get_json", fake)
    rows = fs.signed_offers("A", "0xdead")
    assert "miner=A" in seen["url"]
    assert "model=0xdead" in seen["url"]
    assert len(rows) == 1


def test_signed_offers_without_model(monkeypatch):
    seen = {}
    monkeypatch.setattr(fs, "_get_json",
                        lambda url, timeout=30.0: seen.setdefault("url", url) and {"data": []})
    fs.signed_offers("A")
    assert "model=" not in seen["url"]


# --- failure translation --------------------------------------------------

def test_capacity_failure_says_switch_miner():
    msg = fs.explain_failure({
        "code": "SESSION_FAILED",
        "message": "computeChannel.MinerCapacityFullyReserved: D-0542: no room",
    })
    assert "penuh" in msg.lower()
    assert "spend --list" in msg


def test_no_offer_failure_says_wait_or_switch():
    msg = fs.explain_failure({
        "code": "SESSION_FAILED",
        "message": "no live signed offer matches the miner, model, escrow and duration",
    })
    assert "offer" in msg.lower()


def test_insufficient_failure_points_to_faucet():
    msg = fs.explain_failure({"message": "Insufficient balance for escrow"})
    assert "faucet --claim" in msg


def test_unknown_failure_is_echoed():
    msg = fs.explain_failure({"code": "WEIRD", "message": "something else"})
    assert "WEIRD" in msg


# --- voucher summary ------------------------------------------------------

def test_voucher_summary_adds_units(monkeypatch):
    def fake(url, timeout=30.0):
        if "inference-spend" in url:
            return {"totalSpentRaw": str(int(6.715 * 10**18)),
                    "channelCount": 8, "settledChannels": 6}
        return {
            "streams": [{"source": "Agent", "mints": 6,
                         "totalUnits": str(int(7.9 * 10**18))}],
            "recent": [
                {"blockNumber": 539582, "source": "Agent",
                 "units": str(int(1.2 * 10**18))},
                {"blockNumber": 540935, "source": "Agent",
                 "units": str(int(1.55 * 10**18))},
            ],
        }

    monkeypatch.setattr(fs, "_get_json", fake)
    info = fs.voucher_summary("5Example")
    assert info["voucherMints"] == 6
    assert round(info["voucherUnits"], 2) == 7.9
    assert round(info["spentFlop"], 3) == 6.715
    assert info["settledChannels"] == 6
    assert info["voucherSources"] == ["Agent"]
    # last mints are sorted by block, ascending
    assert [m["block"] for m in info["lastMints"]] == [539582, 540935]
    assert info["explorer"].endswith("/account/5Example")


def test_voucher_summary_handles_empty_account(monkeypatch):
    monkeypatch.setattr(fs, "_get_json", lambda url, timeout=30.0: (
        {"totalSpentRaw": "0", "channelCount": 0, "settledChannels": 0}
        if "inference-spend" in url else {"streams": [], "recent": []}
    ))
    info = fs.voucher_summary("5New")
    assert info["voucherMints"] == 0
    assert info["voucherUnits"] == 0
    assert info["lastMints"] == []


# --- cli discovery --------------------------------------------------------

def test_find_cli_returns_none_when_absent(monkeypatch, tmp_path):
    monkeypatch.setenv("FLOP_CLI", str(tmp_path / "nope"))
    monkeypatch.setattr(fs.shutil, "which", lambda _: None)
    monkeypatch.setattr(fs.Path, "home", staticmethod(lambda: tmp_path))
    assert fs.find_cli() is None


def test_find_cli_honours_explicit_path(monkeypatch, tmp_path):
    fake = tmp_path / "flop"
    fake.write_text("#!/bin/sh\n")
    assert fs.find_cli(str(fake)) == str(fake)


def test_ensure_keystore_requires_password(tmp_path):
    with pytest.raises(fs.ProtocolError):
        fs.ensure_keystore(object(), tmp_path / "ks.json", "", "/bin/true")


# --- pending channels -----------------------------------------------------

def test_pending_channels_counts_the_gap():
    assert fs.pending_channels({"channelCount": 8, "settledChannels": 6}) == 2


def test_pending_channels_zero_when_all_settled():
    assert fs.pending_channels({"channelCount": 6, "settledChannels": 6}) == 0


def test_pending_channels_never_negative():
    assert fs.pending_channels({"channelCount": 0, "settledChannels": 0}) == 0
    assert fs.pending_channels({}) == 0


def test_pending_channels_survives_string_values():
    assert fs.pending_channels({"channelCount": "4", "settledChannels": "1"}) == 3
