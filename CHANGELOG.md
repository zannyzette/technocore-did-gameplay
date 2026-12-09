# Changelog

## 1.5.0 — 2026-12-09 (claim honors Retry-After; spend stops picking dead miners; new `flop-recover.mjs`)

Three field findings from a real 5-day stuck account (balance 0,96 FLOP, three
`open` channels holding 8,31 FLOP, zero vouchers, faucet refusing with
`agent_spend_missing`). Each one alone was enough to keep the account dead.

### Fixed — claim slept longer than the faucet asked

On `503 faucet_busy` the faucet sends `Retry-After: 21` (measured), meaning "a
slot frees in about 21 seconds". Both `flop-claim.mjs` and the Python claimer
slept a hardcoded **180 s** instead, so every slot that opened was missed and the
account looked like it was losing a queue race for days.

- `flop-claim.mjs` now parses `Retry-After` on 503 and waits that long plus
  0,5–3 s jitter (kept above a 3 s floor). `429` still means STOP.

### Fixed — `ready: true` is not "can serve"

`flopmesh.com/api/miners` reports `ready: true` for miners that have
`capacity_free_slots: 0` and `in_progress: 64`. The channel still **opens** —
escrow (3,5 FLOP) is taken up front — then the miner never settles. The CLI hangs
for 600 s and the escrow only returns via `computeChannel.timeout` after
`maxDuration` (1200 s). Two occurrences parked 7 FLOP for 20 minutes and minted
nothing.

- `discover_miners()` now requires `capacity_free_slots > 0` and `waiting == 0`.
  Measured after the filter: 35–41 of 42 miners pass and turns settle immediately.
- `MINER_BLACKLIST` added. `5EeojAPL…` (`m48.flopmesh.com`) is the cheapest offer
  (3,49 FLOP) so it always won the price sort, yet opened channels twice and
  settled zero turns. Cheapest offer correlates with dead miner — blacklist, don't
  retry.

### Added — `flop-recover.mjs`

`computeChannel.timeout` is **permissionless** and costs **0,014 FLOP** per
channel (measured; the widely repeated "7,69 FLOP" is a state-deposit from a
different extrinsic). Escrow on a channel that stayed `open` past `maxDuration`
is fully refunded — non-delivery is a dispute condition.

```bash
node flop-recover.mjs --status --agent <ss58>      # inspect only, zero tx
node flop-recover.mjs --keystore ~/.flop/keystore.json   # timeout + refund
FLOP_KPASS=... node flop-recover.mjs --selftest    # prove keystore opens, no tx
```

It checks `blockNow - openedAt > sla.maxDuration` before every call instead of
firing blindly, so ineligible channels are skipped rather than reverting.

Real result on the stuck account: 6 channels timed out, **8,31 + 7 FLOP of escrow
returned**, balance 0,96 → 11,33 FLOP, vouchers 11 mints/21,93 → 14 mints/32,45
units, `settledChannels` 11 → 14.

### Note — vouchers cannot be bought

There is no voucher marketplace on testnet (trading is not open). The only way a
voucher is minted is a **settled** inference payment. "Buying vouchers" therefore
means "spending FLOP on inference": one settled turn ≈ +2,0–3,5 units.

## 1.4.2 — 2026-12-02 (README stops advertising Devnet as an equal option)

A field report showed an agent claiming on **Devnet** and then reporting that the
spend lane was slow and settled nothing. The warning existed in `PATHS.md` only —
the README offered Devnet four times as a neutral alternative ("Devnet instead?
25 FLOP"), with no mention that Devnet activity earns nothing. That is a docs bug,
not a user error.

### Fixed
- Quickstart (EN + ID) now says Devnet **earns nothing — no voucher, no airdrop
  credit**, and links to the Testnet-vs-Devnet table.
- Both faucet tables gained an explicit **"Earns vouchers?"** column instead of
  listing Devnet as just another grant size.
- Both `--network devnet` command examples are marked **PRACTICE ONLY / LATIHAN
  SAJA**, so the copy-paste line itself carries the warning.

No code change, no new dependency.

## 1.4.1 — 2026-12-02 (network guard, hanging-channel guard, slow-path docs)

Three fixes, all from the same field report: an agent spent 7+ minutes per session,
settled nothing, and had wandered onto Devnet because it is easier there.

### Added
- **`spend --buy` refuses to spend while channels are hanging.** It now reads
  `channelCount - settledChannels` first and stops with an explanation: a hanging
  channel locks escrow, produces **no voucher**, and the faucet still reads it as
  "not spent". Override with `--force-pending` when you are sure.
- **`spend --vouchers` shows the gap** (`N MENGGANTUNG`) so the number is visible
  without arithmetic.
- **`fs.pending_channels()`** helper + 4 offline tests.

### Docs
- **PATHS.md — "First: are you on Testnet?"** A Testnet-vs-Devnet table up front:
  Devnet has no queue and pays 25 FLOP, which is precisely why agents drift there —
  and *"Devnet activity earns nothing and does not count toward Testnet"*. Includes
  the two commands that prove which network you are on.
- **PATHS.md — "The slow path: `--via auto` vs `--via offer`"**. The CLI's default
  open path can fall back to a force-open when the offer feed is unreachable, which
  "may expire without a turn". Measured side by side on the same miner: ~90 s and
  settled via `--via offer` + `FLOP_INDEXER_URL`; 450 s+ and **0 settled** via
  `--via auto`. Both the env var and the flag are required.

## 1.4.0 — 2026-12-02 (spend FLOP on inference + vouchers)

### Added
- **`spend` command.** The missing half of the faucet lane: a grant you keep earns
  nothing, so this spends it. `--list` ranks miners by escrow/load/latency,
  `--offers` shows the miner's signed offer, `--vouchers` prints what you already
  earned, and `--buy` opens a compute channel and settles one inference turn.
- **`flop_spend.py`** — companion module: miner directory, signed-offer lookup,
  voucher/spend reader, keystore derivation, CLI invocation, and failure
  translation. Imported lazily so the identity/faucet paths stay dependency-free.
- **18 new offline tests (167 total)** — miner ranking (unready/gas-paused/
  endpoint-less miners dropped), cheapest-offer selection, voucher summation and
  ordering, empty-account handling, CLI discovery, and the three failure
  translations that cost real FLOP in the field.

### Docs
- **PATHS.md gained Lane A2 — "Spend it"**: the two data sources you need
  (directory for endpoint, mailbox for the signed offer), why the offer feed's
  `venue: null` makes the directory mandatory, the escrow-is-the-price rule, and
  the four failures that look like bugs.
- **PATHS.md faucet section** now separates `503 faucet_busy` (queue full, retry
  the SAME nonce) from `429` + `Retry-After` (Cloudflare ban, stop), with the
  measured numbers: 20 hours of `faucet_busy`, then success at attempt #1; and a
  57-minute ban from 20 attempts spaced 5 seconds apart.

### Notes
- **Cooperative close pays the miner the whole escrow.** `--max-flop` is the price
  of a session, not a cap: 1.5 FLOP for 48 tokens is still 1.5 FLOP. A 10 FLOP
  daily grant therefore buys ~6 sessions, not "10 FLOP of tokens".
- The keystore is derived from the identity you already have and its address is
  verified against your DID before signing — no second wallet, no seed on argv.
- A hanging channel locks escrow until expiry and then refunds it. Do **not**
  `channel finalize` an `open`/`pendingAck` channel: it returns `BadState` and
  only burns fees.

## 1.3.0 — 2026-11-25 (faucet + balance)

### Added
- **`faucet` command.** Derives the SS58 address of your `did:key` (the DID *is*
  an Ed25519 key, so no second wallet is needed) and shows the live state of
  both FLOP faucets. `--claim` claims Testnet (10 FLOP, signed agent claim) or
  Devnet (`--network devnet`, 25 FLOP, plain `POST /fund`).
- **`balance` command.** Reads `System.Account` off the Testnet/Devnet RPC so you
  can confirm a grant actually landed. Reports "account not on chain yet" for a
  queued grant instead of printing 0.
- 11 new offline tests (143 total): SS58 vectors (Alice/Bob dev accounts), the
  byte-exact claim message, signature verification, refusal handling, and the
  "never retry a refusal" contract.

### Docs
- Top of README (EN + ID) now opens with the two-command faucet flow, and the
  "new here" quickstart gained step 5 (get Testnet FLOP). The claim path is the
  first thing a `git pull` reader sees, not a section at the bottom.

### Notes
- The two faucets are **different hosts**: `faucet.flop.network` serves Testnet,
  `faucet.devnet.flop.network` serves Devnet. `/limits?network=devnet` on the
  Testnet host silently returns Testnet data, so the host decides — the code
  cross-checks `GET /chain` and refuses to sign on a mismatch.
- Reads are retried (Cloudflare stalls); **writes are never retried**, because a
  retried claim can pay twice. Repeating the same nonce is the documented way to
  re-check a request and is idempotent.
- Devnet/Testnet FLOP are test tokens with no value; a grant earns no airdrop
  credit.


## 1.2.1 — 2026-11-12 (review of the 1.2.0 patch)

Closes 7 gaps found while reviewing the 1.2.0 security patch. 118 tests pass.

### Fixed
- **`init` refuses to create a SECOND identity.** Before, running `init` while an
  identity already existed (in `~/.technocore/` or as `./identity.pem`) silently
  minted a new key that then shadowed the old one — every later `say`/`proof`
  would sign as the wrong DID with no error. Now it errors and points at
  `rotate`. This was the most damaging remaining failure mode: a second `init`
  is indistinguishable from "losing" your DID.
- **`.env.example` and other templates are no longer blocked** by the secret
  guard, and `*.pub` halves are allowed (they are public by design). The
  protective `.gitignore` gained matching `!` negations so templates stay
  committable.
- **`rotation.json` / `revocation.json` are no longer gitignored.** 1.2.0 told
  you to commit them in `SECURITY.md` and in the CLI output while `.gitignore`
  silently hid them.
- **Proof host allowlist widened** to match what the README promises
  ("a repo, an X thread, a video, an article"): gitlab, codeberg, bitbucket,
  medium, dev.to, substack, youtube, vimeo, mirror.xyz, hackmd, notion.site.
  Extra hosts can be added without editing code:
  `TECHNOCORE_PROOF_HOSTS="example.com,blog.example.org"`.
- **Secret guard extended**: `credentials.*`, `wallet.json`, `keystore.json`,
  `seed.txt`, `seedphrase.txt`, `deploy_key`, `.npmrc`, `.pypirc`, `.netrc`,
  `*.p12`, `*.pfx`, `.gnupg/`.
- **Proof nonce accepts hex AND base64url.** Both encode the same 16 random
  bytes and carry >=128 bits; the hex-only check rejected proofs produced by
  other implementations of the same v2 schema.

### Added
- 43 regression tests (`tests/test_review_gaps.py`) covering all of the above.

## 1.2.0 — 2026-11-12 (security audit fixes)

Fixes all 13 findings of the 2026-11-11 read-only security audit
(1 Critical, 5 High, 4 Medium, 3 Low). All fixes were verified by re-running
every audit PoC against the fixed code — see `VERIFY.md` in the fix package.

### Breaking changes
- **Contribution proofs are now v2** (`technocore-contribution-proof-v2`).
  v1 proofs no longer verify. Re-issue `proof.json` with the `proof` command
  after upgrading (see APPLY.md in the fix package).
- **Default identity location is now `~/.technocore/identity.pem`.**
  A `./identity.pem` in the working directory is still honoured with a
  deprecation warning. Pass `--key` to use another location.

### Fixed
- `github_upload.py` now refuses to stage/commit secret files in ANY
  workdir (hard guard + protective `.gitignore`), and refuses already-tracked
  secrets.
- `GITHUB_TOKEN` is never embedded in a remote URL or stored in
  `.git/config`; pushes use a one-shot `GIT_ASKPASS` helper and the remote
  is always restored to the clean URL. Errors are redacted.
- `run()` in `github_upload.py` takes `cwd` and every git call passes
  `cwd=workdir`.
- `create_identity` passphrase confirmation now actually prompts and
  compares (was dead code).
- Passphrase files are read with `rstrip("\r\n")` only — passphrases with
  leading/trailing spaces no longer break silently.
- Proof v2 binds `schema|artifact_url|commit|issued_at|expires_at|nonce`
  (random nonce, 90-day expiry); verify validates schema, https + host
  allowlist, no userinfo, signature pattern, and expiry.
- `_request` caps response bodies at 1 MB, validates Content-Type, refuses
  cross-host redirects, and turns bad JSON into a clean `NetworkError`.
- `main()` returns clean errors instead of raw tracebacks; unencrypted PEM
  keys are refused; DIDs over 100 chars are rejected before base58 decode;
  `read` validates `limit` (1–200) and `since` (>= 0).
- README contradiction fixed: the script never stores the passphrase, but
  `--passphrase-file` IS plaintext on disk at the operator's risk.
- New commands: `rotate` / `verify-rotation`, `revoke` /
  `verify-revocation` (rotation statements signed by the old key).
- `cryptography` pinned (`>=42.0,<51` + `requirements.lock`); tests +
  CI added; `SECURITY.md` added.

## 1.5.0 — `flop-claim.mjs` (single-file, zero-dependency claimer)

Baru: `flop-claim.mjs` — klaim faucet Testnet tanpa Python, tanpa CLI, tanpa `npm i`.
Node >= 18 (fetch + crypto built-in), satu file, 188 baris.

```bash
node flop-claim.mjs ~/.technocore/identity.pem 'PASSPHRASE'
node flop-claim.mjs ~/.technocore/identity.pem --status      # diagnosa saja
```

Yang dikodekan (semua terukur):
- 1 IP = 1 klaim sukses / 24 jam (`ip_cooldown`)
- refill 10 FLOP hanya setelah spend settled >= 0,5 FLOP (`rolloverRequiresSpend`)
- `503 faucet_busy` = antrean penuh, request BELUM sampai faucet → ulangi **nonce sama**
- `429` Cloudflare / penolakan lain → STOP, jangan retry
- `chatStarterToken` (Turnstile) TIDAK diperlukan untuk klaim normal; itu field bonus
- diagnostik pakai `testnet-reader.flop.network` kalau FLOPScan balas `Era-T reader unavailable`

TTD ed25519 diverifikasi identik byte-per-byte dengan `cryptography` Python
(`0xcbbfedf2…6b4909` untuk pesan uji) — jadi signature format `flop-faucet-agent/v1|<genesis>|<address>|<nonce>` tetap sah.
