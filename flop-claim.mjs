#!/usr/bin/env node
// flop-claim.mjs — klaim faucet FLOP TESTNET untuk satu DID. Nol dependency (Node >= 18).
//
// Pakai:
//   node flop-claim.mjs ~/.technocore/identity.pem 'PASSPHRASE'
//   node flop-claim.mjs ~/.technocore/identity.pem              # passphrase ditanya
//   node flop-claim.mjs ~/.technocore/identity.pem 'PW' --status # diagnosa saja, tidak klaim
//
// Aturan yang dikodekan (terukur, bukan tebakan):
//   * 1 IP = 1 klaim sukses / 24 jam  -> klaim kedua dari IP sama = ip_cooldown
//   * refill 10 FLOP hanya kalau grant sebelumnya sudah dipakai (settled >= 0,5 FLOP)
//   * 503 faucet_busy = antrean penuh, request BELUM sampai faucet -> ulangi NONCE SAMA
//   * 429 Cloudflare = STOP. Penolakan lain = STOP (retry = tambah throttle)

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import readline from 'node:readline/promises';

const FAUCET = 'https://faucet.flop.network';
const GENESIS = '0x918abd58fb16306b30ef3886514cfaebffecb4de43e82b6f8ec4795c43cfd800';
const READERS = ['https://testnet-reader.flop.network', 'https://testnet.flopscan.io'];
const MAX_BUSY_TRIES = 4;
const BUSY_GAP_MS = 180_000;
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

// ---------------------------------------------------------------- helpers
const b58 = (buf) => {
  let n = BigInt('0x' + (buf.length ? buf.toString('hex') : '0'));
  let out = '';
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  let zeros = 0;
  while (zeros < buf.length && buf[zeros] === 0) zeros++;
  return '1'.repeat(zeros) + out;
};

const blake2b = (data, outLen) => crypto.createHash('blake2b512').update(data).digest().subarray(0, outLen);

const ss58 = (pub32) => {
  const payload = Buffer.concat([Buffer.from([42]), pub32]);
  const checksum = blake2b(Buffer.concat([Buffer.from('SS58PRE'), payload]), 2);
  return b58(Buffer.concat([payload, checksum]));
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function req(url, body, timeoutMs = 25_000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: body === undefined ? 'GET' : 'POST',
      headers: body === undefined
        ? { 'user-agent': 'flop-claim-node/1.0' }
        : { 'content-type': 'application/json', 'user-agent': 'flop-claim-node/1.0' },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: ctrl.signal,
    });
    const text = await res.text();
    let json = {};
    try { json = text ? JSON.parse(text) : {}; } catch { json = { raw: text.slice(0, 200) }; }
    return { status: res.status, json, headers: res.headers };
  } catch (e) {
    return { status: 0, json: { error: String(e?.message || e) }, headers: new Map() };
  } finally { clearTimeout(t); }
}

async function readerGet(path) {
  for (const base of READERS) {
    const r = await req(base + path, undefined, 15_000);
    if (r.status === 200 && !r.json.error) return r.json;
  }
  return null;
}

async function outIp() {
  const r = await req('https://api.ipify.org', undefined, 10_000);
  return typeof r.json === 'string' ? r.json : (r.json.raw || '?');
}

// ---------------------------------------------------------------- main
async function main() {
  const argv = process.argv.slice(2);
  const flags = argv.filter((a) => a.startsWith('--'));
  const pos = argv.filter((a) => !a.startsWith('--'));
  const statusOnly = flags.includes('--status');

  if (!pos.length) {
    console.log(fs.readFileSync(new URL(import.meta.url), 'utf8').split('\n').slice(2, 11).join('\n'));
    process.exit(2);
  }

  const keyPath = pos[0].replace(/^~/, os.homedir());
  let pass = pos[1];
  if (!pass) {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    pass = await rl.question('passphrase: ');
    rl.close();
  }

  // --- identity
  let priv;
  try {
    priv = crypto.createPrivateKey({ key: fs.readFileSync(keyPath), passphrase: pass.trim(), format: 'pem' });
  } catch (e) {
    console.log(`GAGAL baca identity (${e.code || e.message}) — passphrase salah atau bukan PEM.`);
    process.exit(1);
  }
  const spki = crypto.createPublicKey(priv).export({ type: 'spki', format: 'der' });
  const pub = spki.subarray(spki.length - 32);
  const address = ss58(pub);

  console.log(`1. alamat SS58   : ${address}`);
  console.log(`2. IP keluar     : ${await outIp()}   (1 IP = 1 klaim / 24 jam; agent lain di box ini ikut terhitung)`);

  // --- faucet limits
  const lim = await req(`${FAUCET}/limits`, undefined, 15_000);
  if (lim.status !== 200) {
    console.log(`   faucet tidak terbaca (HTTP ${lim.status}) — coba lagi nanti.`);
    process.exit(1);
  }
  const f = lim.json.faucet, ag = f.agent;
  console.log(`3. faucet        : status=${f.status} pending=${f.pendingGrants} signingHeld=${lim.json.signingHeld}`);
  console.log(`   syarat refill : ${ag.refillFlop} FLOP kalau sudah spend >= ${ag.minimumRefillSpendFlop} FLOP (rolloverRequiresSpend=${ag.rolloverRequiresSpend})`);

  // --- on-chain state
  const spend = await readerGet(`/api/accounts/${address}/inference-spend`);
  const acct = await readerGet(`/api/accounts/${address}`);
  const settled = spend ? Number(spend.settledChannels) : null;
  const channels = spend ? Number(spend.channelCount) : null;
  const bal = acct && acct.balance !== undefined ? Number(BigInt(acct.balance)) / 1e18 : null;

  console.log(spend
    ? `4. spend settled : ${(Number(BigInt(spend.totalSpentRaw)) / 1e18).toFixed(4)} FLOP (${settled} settled / ${channels} channel)`
    : '4. spend settled : tidak terbaca (reader down) — diagnostik kurang lengkap');
  console.log(`5. saldo         : ${bal !== null ? bal.toFixed(4) + ' FLOP (snapshot indexer, bisa telat)' : 'tidak terbaca'}`);

  // --- verdict
  console.log('6. VERDICT:');
  if (settled === 0 && bal !== null && bal > 0) {
    console.log('   - belum ada channel SETTLED -> faucet menolak `agent_spend_missing`.');
    console.log('     OBAT: belanja dulu min 0,5 FLOP lewat CLI resmi, baru klaim lagi.');
    console.log('     FLOP_INDEXER_URL=https://mailbox.testnet.flop.network flop --network testnet \\');
    console.log('       session run --miner <ss58> --model <slug> --endpoint <url> --via offer \\');
    console.log('       --max-flop 1.5 --max-duration 180 --prompt "Reply with exactly: OK"');
  } else if (settled !== null && channels !== null && channels > settled) {
    console.log(`   - ${channels - settled} channel MENGGANTUNG -> escrow terkunci sampai expiry.`);
    console.log('     Jangan belanja lagi, jangan `channel finalize` di state open/pendingAck.');
  } else {
    console.log('   - kalau ditolak `ip_cooldown`: IP ini sudah klaim sukses < 24 jam lalu.');
    console.log('     Tunggu 24 jam atau pakai IP lain. Retry lebih cepat = throttle.');
  }

  if (statusOnly) { console.log('\n(--status: tidak mengirim klaim)'); return; }

  // Antrean penuh = jangan burst. Terukur 3 Des 2026: 4 percobaan dalam 4 detik
  // memicu Cloudflare 1015 dengan Retry-After 3592s (blokir ~1 jam).
  // Karena itu default = SATU tembakan per jalan; ulangi manual 10-15 menit lagi.
  const MAX_TRIES = Math.max(1, Number(process.env.FLOP_TRIES || 1));
  const GAP_MS = Number(process.env.FLOP_GAP_SEC || 600) * 1000;

  // --- claim
  const nonce = Date.now();
  const msg = Buffer.from(`flop-faucet-agent/v1|${GENESIS}|${address}|${nonce}`);
  const signature = '0x' + crypto.sign(null, msg, priv).toString('hex');
  const body = { address, nonce, signature };
  console.log(`\n7. KLAIM         : nonce=${nonce} (diulang sama persis kalau 503)`);

  for (let attempt = 1; attempt <= MAX_TRIES; attempt++) {
    const r = await req(`${FAUCET}/v1/testnet/agent-claims`, body, 40_000);
    const reason = String(r.json.reason || r.json.error || `http_${r.status}`);
    if (r.json.success || r.json.txHash || r.json.amount) {
      console.log(`   OK  +${r.json.amount ?? '?'} FLOP  tx=${r.json.txHash ?? '-'}`);
      console.log('   Cek 1 menit lagi: saldo alamat itu harus naik.');
      return;
    }
    if (r.status === 429) {
      const ra = Number(r.headers.get?.('retry-after') || 0);
      console.log(`   STOP: Cloudflare 1015 (Retry-After ${ra || '?'}s ≈ ${ra ? Math.round(ra / 60) : '?'} menit).`);
      console.log('   IP ini diblokir sementara. Tiap percobaan tambahan memperpanjang. Jangan diulang.');
      process.exit(1);
    }
    if (r.status === 503 && /busy|queue/i.test(reason + JSON.stringify(r.json))) {
      console.log(`   [${attempt}/${MAX_TRIES}] 503 antrean penuh (request belum sampai faucet).`);
      if (attempt < MAX_TRIES) {
        // ⛔ JANGAN pakai GAP buta. Server mengirim `Retry-After` (terukur 21 detik
        // pada 8 Des 2026) yang artinya "slot akan kosong segitu lagi". Tidur lebih
        // lama dari itu = kalah terus sambil terlihat seperti antrean rebutan.
        const ra = Number(r.headers.get?.('retry-after') || 0);
        const waitMs = ra > 0 ? Math.max(3000, ra * 1000 + 500 + Math.random() * 2500) : GAP_MS;
        console.log(`   ulang dengan nonce SAMA dalam ${(waitMs / 1000).toFixed(1)}s` +
          (ra > 0 ? ` (Retry-After ${ra}s)` : '') + '...');
        await sleep(waitMs);
      } else {
        console.log(`   Antrean global sedang penuh (pending ${f.pendingGrants}). JANGAN tembak lagi sekarang.`);
        console.log('   Tunggu 10-15 menit lalu jalankan perintah yang sama. Cron harian sudah menangani ini.');
      }
      continue;
    }
    console.log(`   DITOLAK: ${reason}`);
    if (/cooldown/i.test(reason)) console.log('   -> tunggu 24 jam / ganti IP. Jangan retry.');
    else if (/spend/i.test(reason)) console.log('   -> belanja dulu (min 0,5 FLOP settled), baru klaim.');
    process.exit(1);
  }
  console.log('   Antrean masih penuh. Berhenti — jangan burst (429 = blokir 1 jam).');
  process.exit(1);
}

main().catch((e) => { console.error('ERROR:', e?.message || e); process.exit(1); });