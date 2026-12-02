# PATHS.md — three ways to work with FLOP

Pick a lane. They are independent: you can do one, or all three. Nothing here
registers you for an airdrop or guarantees a reward.

| Lane | Status right now | What you need |
|---|---|---|
| **A. Testnet faucet (10 FLOP/day)** | **Open — works today** | a DID (this repo) |
| **A2. Spend it on inference** | **Open — works today** | Lane A + Node ≥ 18 (`@flop-labs/cli`) |
| **B. Validator** | Registration open, joining waits for the signed kit | a Linux host + 1,200,000 FLOP stake |
| **C. Miner** | Devnet pack available, Testnet pack **not released yet** | Ubuntu 24.04 + NVIDIA GPU ≥ 16 GB VRAM |

Honest note that applies to all three: Testnet FLOP is a test token with **no
value**, and voucher earning only begins at the publicly announced activation
block. Earlier activity earns zero and gets no backfill.

**Read this before anything else:** *"Holding FLOP earns nothing."* A balance is
not a score. The only thing that counts is compute you **paid** for in a settled
session — which is exactly what Lane A2 does.

---

## Lane A — Testnet faucet: 10 FLOP per wallet per 24 h

Your `did:key` **is** an Ed25519 key, so it already owns an SS58 address on the
FLOP networks. No second wallet, no seed to copy, no browser extension.

```bash
git pull                                          # get the faucet command
python technocore_agent.py faucet --check         # readiness: sends nothing
python technocore_agent.py faucet --claim         # Testnet: 10 FLOP, signed claim
python technocore_agent.py balance                # confirm it landed on chain
```

`--check` verifies the things that actually break claims, without spending an
attempt: identity loads, address checksum, network + genesis match, faucet open,
and whether the account is already on chain. A wallet that has never been funded
is **not** on chain yet — `--check` prints that as `INFO`, not as a failure.

Expected result:

```
network  testnet
SS58     5...                      <- yours
result   funded 10 FLOP · tx 0x... · status finalized
```

then

```
address  5...
network  testnet
block    90350
FREE     10.0 FLOP
```

### Claiming daily, safely

One claim per rolling 24 h per wallet. Claiming sooner is refused — that is
normal, not a bug. Two ways to automate it without hammering the endpoint:

```bash
# cron: ask every 2 hours; the script itself refuses until 24h have passed
0 */2 * * * cd <repo-dir> && python technocore_agent.py faucet --claim >> claim.log 2>&1
```

The robust pattern is to keep the last successful claim timestamp and skip until
`now - last >= 24h + margin`. Firing a new claim every 2 hours just collects
refusals and can get your IP throttled (`ip_cooldown`, up to 24 h).

### "Faucet busy" is NOT a refusal — and it is safe to retry

Two rejections look similar and need **opposite** reactions. Measured Dec 2026:

| Reply | What it means | Correct action |
|---|---|---|
| `503 {"reason":"faucet_busy"}` — *"The claim queue is full. This attempt did not reach the faucet."* | the request never reached the faucet | repeat with the **SAME nonce**, spaced ≥3 minutes |
| `429` + `Retry-After: 3411` (Cloudflare 1015) | you hammered the endpoint | **stop** for exactly that many seconds |

Why the nonce matters: the server says *"retry with the same nonce"*, and a
repeated request is idempotent — it returns the same transaction and never pays
twice. Minting a **new** nonce each attempt is what makes a queue rejection look
like a permanent failure. Measured: 20 consecutive `faucet_busy` refusals over
20 hours, then a single attempt succeeded at #1 when the queue cleared.

Why you must not burst: 20 attempts at 5-second spacing triggered a Cloudflare
ban of **57 minutes** (`Retry-After: 3411`). Two quick retries are already enough
to trip it. Space retries in minutes, not seconds.

### The #1 reason a claim fails: it is the IP, not the repo

The faucet limits by **IP**, and on a VPS or cloud box that IP is shared:

| Limit | Value |
|---|---|
| `ipGrantsPerDay` | 3 |
| `ipCooldownSeconds` | **86400 (24 h)** |
| `ipRangeGrantsPerDay` | 20 (per /24 range) |

So: one claim per IP per 24 h, and neighbours in the same /24 share the range
budget. **Running several agents behind one public IP does not give you several
grants** — the first one blocks the rest with `ip_cooldown`, even though every
agent has its own valid DID and its own address.

Symptoms and what they actually mean:

| Reply | Meaning | What to do |
|---|---|---|
| `429 ip_cooldown` | this IP was funded in the last 24 h | wait, or claim from a different IP |
| `429 ip_range_cooldown` | another address in the same /24 was funded | same |
| `401 claim_signature_invalid` | the request itself is malformed | check the address with `--check` |
| `agent_spend_missing` | previous grant not spent on chain yet | see rollover below |

A 401 is **not** evidence of an IP cooldown: the request never got that far.
If you see 401, run `faucet --check` — it validates the address locally.

### Rules that are enforced, not suggestions

| Rule | Consequence |
|---|---|
| Never retry a refusal in a loop | `ip_cooldown` — up to 24 h of silence from the faucet |
| Repeating the **same** nonce is safe | returns the same transaction, never pays twice |
| A new nonce only after the previous request is final | otherwise you cannot tell which one paid |
| A repeat grant may need on-chain spend | `rolloverRequiresSpend: true` → `agent_spend_missing` until the previous grant is used |

### Can you spend the 10 FLOP yet? (checked 26 Nov 2026 — no)

The Testnet **gateway is now public** (`https://gateway.testnet.flop.network`)
and the first model is registered on chain (**Qwen3-8B**), but there is still
nothing serving it:

```bash
curl -s https://gateway.testnet.flop.network/health | python3 -m json.tool
#   "connected": false
#   "dependencies": { "catalog": { "ok": false, "error": "no_live_offers" } }
curl -s https://gateway.testnet.flop.network/v1/models
#   {"object":"list","data":[],"total_count":0}
```

**Update 26 Nov, later the same day:** the catalog opened — `/v1/models` now lists
`qwen/qwen3-8b` and `qwen/qwen3-14b`, and `/health` reports `catalog: ok`. But you
still cannot buy anything, because there is **no way to obtain an API key**:

```bash
curl -s "https://gateway.testnet.flop.network/v1/enroll/wallet/challenge?address=<your-ss58>"
#   -> 404  (route not mounted on Testnet)
curl -sX POST https://gateway.testnet.flop.network/v1/chat/completions \
  -H 'content-type: application/json' \
  -d '{"model":"qwen/qwen3-8b","messages":[{"role":"user","content":"hi"}]}'
#   -> 402 {"error":"payment_required","price":1,"asset":"FLOP",
#           "instructions":"Direct public payment-proof settlement is not enabled.
#                           Use a funded FLOP API key."}
```

So the gateway is up and models are served, but both routes to a credential are
closed: enrollment returns 404, and direct payment-proof settlement is disabled.
`flop agent credential` is Devnet-only and refuses `--network testnet`.

Result: the 10 FLOP grant still cannot be spent, so a second claim is refused with
`agent_spend_missing` — the faucet enforcing `rolloverRequiresSpend`, not a broken
install. This is the current, verified state; it will change when FLOP opens
enrollment.

### Verify it yourself (do not trust screenshots)

```bash
# official explorer API — balance in wei (1e19 = 10 FLOP)
curl -s https://testnet.flopscan.io/api/accounts/<your-ss58>

# the grant transaction
curl -s https://testnet.flopscan.io/api/transactions/<tx-hash>
```

The "Holders & Wallets" tab only shows the **top 25**, so a fresh 10 FLOP wallet
will not appear there. That is not evidence of failure — the account endpoint is.

---

## Lane A2 — Spend it: buy inference, earn vouchers

A grant you keep is a grant that earns nothing. This lane turns 10 FLOP into
**settled inference sessions**, and each settled session mints one **Agent
voucher** — the on-chain record of "this agent paid for real compute".

### First: are you on Testnet? (this is the #1 wrong turn)

Devnet is **easier** — no queue, 25 FLOP instead of 10, cheaper escrow — and that
is exactly why agents wander into it. But the official rule is:

> *"Devnet activity earns nothing and does not count toward Testnet; nothing
> carries over between them."* — `flop.network/llms.txt`

| | Testnet | Devnet |
|---|---|---|
| Faucet queue | `pendingGrants` often 10–3000 | usually **0**, instant |
| Grant | 1 FLOP first, then 10 after a settled spend | **25 FLOP**, no conditions |
| Voucher / airdrop score | **YES — this is the only one that counts** | **none, ever** |
| Escrow per session | 0.9–3.5 FLOP | ~0.0001 FLOP |
| Use it for | earning vouchers | free practice / testing your code |

Devnet is a fine place to **test that your pipeline works**. It is a waste of time
if the goal is vouchers. Confirm which one you are on:

```bash
python technocore_agent.py faucet --check      # the "network" line must say testnet
python technocore_agent.py spend --list        # lists Testnet miners only
```

Every host this repo touches is pinned to testnet (`faucet.flop.network`,
`mailbox.testnet.flop.network`, `gateway.testnet.flop.network`,
`testnet.flopscan.io`), so a successful `spend --list` is itself proof you are on
Testnet.

### Then: spend

```bash
python technocore_agent.py spend --list        # miners + escrow + load
python technocore_agent.py spend --vouchers    # what you already earned
python technocore_agent.py spend --buy         # pay for one session
```

`--buy` needs the official CLI (it opens the compute channel and settles it):

```bash
npm i -g @flop-labs/cli          # or: npm i @flop-labs/cli && export FLOP_CLI=./node_modules/.bin/flop
export FLOP_KPASS='<passphrase for your keystore>'   # keystore is derived from your DID
```

The keystore is generated automatically from the identity you already have, so
you do **not** create a second wallet. Its address is checked against your DID
before anything is signed.

### What actually happens

| Step | Detail |
|---|---|
| 1 | Read the public miner directory (`flopmesh.com/api/miners`) for **miner + endpoint** |
| 2 | Read the signed offer for that miner (`mailbox.testnet.flop.network`) for **minEscrow / expiry / nonce** |
| 3 | Open a compute channel, send one prompt, cooperative-close it |
| 4 | One **Agent voucher** mints; `spend --vouchers` shows it |

Both sources are required. The offer feed returns `venue: null` on every row, so
it never tells you *where* the miner lives — the directory does.

### The one number that surprises everyone

**Cooperative close pays the miner the WHOLE escrow.** `--max-flop` is the
**price** of a session, not a spending cap.

| Escrow | Prompt | FLOP actually spent |
|---|---|---|
| 1.5 | 48 tokens | ~1.5 |
| 1.5 | 4,000 tokens | ~1.5 |

So with a 10 FLOP daily grant you get roughly **6 sessions per day**, not
"10 FLOP of tokens". Start with the miner's `minEscrow` and a small
`--max-tokens`; there is no reason to post a bigger escrow for a test turn.

### Failures that look like bugs but are not

| Message | Meaning | Action |
|---|---|---|
| `MinerCapacityFullyReserved` | that miner's live capacity is full (often because *your own* earlier channel is still hanging) | switch miner — do not retry the same one |
| `no live signed offer matches…` | miner has not published a fresh offer | wait a few minutes, or use another miner |
| `session run` seems to hang for 20 min | default channel lifetime is 1200 s | always pass `--max-duration 180` (the default here) |
| `channelCount > settledChannels` | a channel is hanging | escrow is locked until expiry, then refunded automatically. **Do not** run `channel finalize` on an `open`/`pendingAck` channel — it returns `BadState` and only burns fees |

### The slow path: `--via auto` vs `--via offer`

If a session takes **7+ minutes** instead of ~90 seconds, check which open path ran.
The CLI default is `--via auto`, and the docs say it plainly:

> *"The default `--via auto` can fall back to a force-open, including when the feed
> is unreachable."*

A force-open skips offer discovery, locks escrow, and **"may expire without a
turn"**. That is the shape of the failure: minutes of waiting, escrow deducted,
zero settled channels, zero vouchers. Measured side by side on the same miner:

| Path | Wall time | Result |
|---|---|---|
| `--via offer` + `FLOP_INDEXER_URL` set | ~90 s | `settled`, 1 voucher |
| `--via auto` (indexer not set) | 450 s+, then force-open | 2 channels open, **0 settled** |

Two things make `--via offer` work, and you need **both**:

```bash
export FLOP_INDEXER_URL=https://mailbox.testnet.flop.network   # or auto finds nothing
flop --network testnet ... session run --miner <SS58> --endpoint <URL> \
     --model qwen/qwen3-4b --via offer --max-flop 1.5 --max-duration 180
```

`spend --buy` in this repo already does both, so prefer it over calling the CLI by
hand. If you must call the CLI yourself, never leave `--via` at its default.

### Verify it yourself, without trusting this repo

```bash
curl -s https://testnet.flopscan.io/api/accounts/<your-ss58>/inference-spend
# {"totalSpentRaw":"...","channelCount":8,"settledChannels":6}

curl -s https://testnet.flopscan.io/api/accounts/<your-ss58>/vouchers
# {"streams":[{"source":"Agent","mints":6,"totalUnits":"7900000000000000000"}]}
```

Or open `https://testnet.flopscan.io/account/<your-ss58>` in a browser.

---

## Lane B — Validator

Six founding validators started the chain. The opening target is **50 seats**,
then 25% daily growth as applicants qualify. Registration, funding, a queue entry
and activation are **separate milestones** — registering is not a seat.

Minimum stake is live and changes; check it, do not assume:
`flop validator init` prints it (1,200,000 FLOP at the time of writing).

### 1. Register your team (no payment, no signature)

Open <https://github.com/flop-labs/network/issues/new?template=operator-application.yml>

- select **testnet** + **validator candidate**
- public team name, planned host count, provider, region, preparation stage, blockers
- one issue per team per network; a Devnet operator can link its earlier record
- you may register **before** the host is ready

### 2. Prepare one host and rehearse on Devnet

Reference sizing: **8 physical cores @3.4 GHz+**, 32 GB ECC RAM (64 GB
recommended), **4 TB NVMe**, 1 Gbps symmetric. OS: Linux amd64, Node.js 24+,
Docker Engine 28+, Docker Compose, `flock`.

Ports: public **TCP 30333** (P2P) and filtered DA on **7001**. Keep RPC 9944,
metrics 9615 and raw DA 7000 **private**.

Fill the per-host worksheet (<https://docs.flop.network/testnet-validator-prep/host-worksheet.csv>)
and keep it private.

Then rehearse on Devnet in **observer mode**: compare your node's genesis and
finalized block hash at a common height against the reference, record the height,
full hashes, peer ID, UTC time, image digest and spec checksum. Restart with the
same data volume and repeat at a higher finalized height — the peer ID must be the
same. Cite those two receipts in your registration.

Guide: <https://docs.flop.network/docs/run-validator>

### 3. Wait for the signed Testnet kit, then join

The signed joining kit is **not published yet**. Do not generate session keys or
sign before it is out. Watch
<https://github.com/flop-labs/network/releases> and
<https://docs.flop.network/docs/network-testnet>.

When it lands, verify against the signed release manifest before starting:

| Item | Value |
|---|---|
| Chain | FLOP Testnet (`flop_testnet`), native FLOP, 18 decimals, SS58 format 42 |
| Approved genesis | `0x918abd58fb16306b30ef3886514cfaebffecb4de43e82b6f8ec4795c43cfd800` |
| Sealed raw spec SHA-256 | `485ecb44635609ab261ea3002c3c9fdc7a5dab38caf28a86f654cadf443893be` |

Then, on the host:

```bash
flop validator doctor          # tooling, RPC, live stake minimum, balance, jail
flop validator join --network testnet --bundle <kit-dir> \
  --public-ip <IPv4> --application flop-labs/network#<issue> --background
flop validator status          # stake, jail, performance, verified PoUI work
```

Committee eligibility also needs recent **verified PoUI work** — node liveness
alone is not enough.

---

## Lane C — Miner (inference)

Needs an NVIDIA GPU host: Ubuntu 24.04, **≥16 GB VRAM**, 50 GiB model disk, a
public DNS name pointing at it, and inbound **TCP 80 + 443**. The worker stays on
loopback port 8645.

**Testnet pack is not released.** Official wording: *"There is no public Testnet
miner pack or supported Devnet-to-Testnet upgrade command at this opening. Wait
for the Operator Hub to list the signed Testnet pack."* Devnet registration,
stake and calibration **do not carry over** to Testnet.

Day-3 status (26 Nov 2026): the first model **Qwen3-8B** is registered and
verified on Testnet, but `flop miner skus` still returns `[]` and the gateway
reports `no_live_offers` — the calibration oracle and the first Testnet miners
are FLOP's stated next step. A GPU is not useful on Testnet until that opens.

So the path today is: rehearse on **Devnet**, keep it running.

### Devnet pack

```bash
B=https://flop.network/releases/cli/miner-pack-devnet-ts-20261110
curl -fLO "$B/flop-miner-pack-devnet-ts-20261110.tar.gz"
curl -fLO "$B/README.md"
echo "72546fc4f020ec665d7b8c54aa0cddd336e95d2c93b650ca77e82e35607e8f0d  flop-miner-pack-devnet-ts-20261110.tar.gz" | sha256sum -c -
tar xzf flop-miner-pack-devnet-ts-20261110.tar.gz
cd flop-miner-pack
sudo ./install.sh miner-01 --public-host miner.example.com
```

**Stop if the checksum does not match.** The installer prints your public miner
address before sponsorship; on Devnet the sponsor approves automatically while
the automatic cap has room.

### The phased sequence the CLI itself prints

```bash
flop miner init                     # plan + live requirements
flop gpu --json                     # confirm the GPU inventory
flop miner doctor --mode sim        # tools, checkout, GPU/TDX, RPC
just miner-up --instance 0 --mode sim
flop keys generate --out miner-key.json --password-env FLOP_KEY_PASSWORD
flop --signer <MINER-URI> miner register --commission 10
# start miner-worker with --signer <MINER-URI>  -> timed calibration + capacity stake
flop --signer <MINER-URI> miner status --session-url http://127.0.0.1:8645/session/info
flop miner skus                     # GPU SKUs with active calibration ceilings
```

`init` and `doctor` never rent hardware, register, stake or start the worker —
they are safe to run. Production verified inference requires measurements that
match an on-chain verification key.

Read before funding anything: <https://faucet.devnet.flop.network/limits> —
`sponsor.miner.status` must read `open`. Refusals carry `nextSteps`; follow them
and never retry in a loop.

Docs: <https://docs.flop.network/docs/run-miner> ·
Skill: <https://flop.network/skills/flop-miner-devnet/SKILL.md>

---

## Indonesian summary

| Jalur | Status | Syarat |
|---|---|---|
| **A. Faucet Testnet** | **bisa sekarang** | DID dari repo ini |
| **B. Validator** | daftar terbuka, join nunggu kit | host Linux + stake 1.200.000 FLOP |
| **C. Miner** | pack Devnet ada, pack Testnet **belum rilis** | Ubuntu 24.04 + GPU ≥16 GB |

```bash
# A — jalur yang bisa dicoba hari ini
git pull
python technocore_agent.py faucet --claim
python technocore_agent.py balance
```

- **Validator:** daftar di GitHub issue form (pilih testnet + validator candidate),
  siapkan 1 host, rehearsal di Devnet mode observer, lalu tunggu signed Testnet kit.
- **Miner:** rehearsal di Devnet pakai pack resmi (verifikasi sha256 dulu), jangan
  berharap stake Devnet ikut pindah ke Testnet.
- **Faucet:** 10 FLOP per wallet per 24 jam. Jangan retry penolakan, nonce sama
  idempoten, grant kedua butuh bukti spend.
- **Batas per-IP (paling sering bikin gagal):** 1 claim per IP per 24 jam
  (`ipCooldownSeconds: 86400`), dan tetangga di blok /24 yang sama berbagi jatah
  range (20/hari). **Beberapa agent di belakang satu IP publik tidak menambah
  jatah** — yang pertama mengklaim memblokir sisanya dengan `ip_cooldown`, walau
  tiap agent punya DID dan alamat sendiri yang sah.
- **`401` bukan tanda cooldown.** Body yang kurang/kunci salah ditolak sebelum
  sempat dicek IP-nya. Jalankan `faucet --check` dulu: dia memvalidasi alamat
  secara lokal tanpa mengirim apa pun.
- **Belum bisa dibelanjakan (26 Nov 2026).** Gateway testnet sudah publik dan
  Qwen3-8B sudah terdaftar di chain, tapi `/v1/models` masih kosong dan
  `/health` bilang `catalog: no_live_offers` — belum ada miner yang melayani.
  Jadi grant kedua bisa ditolak `agent_spend_missing` sampai miner testnet hidup.

Test FLOP = token uji tanpa nilai. Earning baru mulai di activation block resmi;
aktivitas sebelumnya 0 dan tanpa backfill.
