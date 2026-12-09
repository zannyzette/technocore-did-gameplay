#!/usr/bin/env node
/**
 * flop-recover.mjs — tarik balik escrow FLOP yang nyangkut di compute channel.
 *
 * KENAPA FILE INI ADA
 * -------------------
 * Channel yang gagal (miner tidak pernah settle) tetap berstatus `open` dan
 * MENAHAN escrow — harga penuh, dipotong di muka saat channel dibuka. Dengan
 * escrow ~3,5 FLOP dan faucet 10 FLOP/24 jam, dua-tiga channel nyangkut sudah
 * cukup untuk membuat saldo tidak bisa dipakai belanja sama sekali.
 *
 * `computeChannel.timeout` adalah jalan keluarnya, dan penting dipahami:
 *
 *   - **Permissionless** — siapa pun boleh memanggil, bukan cuma miner/agent.
 *   - **Murah** — terukur 9 Des 2026: 14.032.905.705.000.000 planck
 *     = **0,014 FLOP** per channel. (Angka 7,69 FLOP yang beredar di catatan
 *     lama adalah state-deposit dari extrinsic LAIN, bukan fee `timeout`.)
 *   - **Refund penuh** — dokumen on-chain: "If the session exceeded its
 *     `max_duration` while still `Open` — the miner reserved capacity but posted
 *     no settlement — this is non-delivery (a dispute condition): the agent's
 *     escrow is refunded and the channel closes."
 *
 * Syarat eligibility: `blockNow - channel.openedAt > channel.sla.maxDuration`.
 * Kalau belum lewat, extrinsic akan revert — jadi script ini mengecek dulu dan
 * melewati (bukan menembak buta).
 *
 * PAKAI
 * -----
 *   node flop-recover.mjs --status                      # lihat saja, nol tx
 *   node flop-recover.mjs --keystore ~/.flop/keystore.json
 *   FLOP_KPASS=... node flop-recover.mjs                # password dari env
 *
 * Butuh: `npm i @flop-labs/cli` (menyertakan @flop-labs/sdk + @polkadot/keyring).
 * Node >= 18.
 */


import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';


const argv = process.argv.slice(2);
const flag = (name) => {
  const i = argv.indexOf(name);
  return i >= 0 ? (argv[i + 1] ?? true) : null;
};

const RPC = flag('--rpc') || 'wss://testnet.flop.network';
const READER = 'https://testnet-reader.flop.network';
const AGENT = flag('--agent');
const KEYSTORE = flag('--keystore') || join(homedir(), '.flop', 'keystore.json');
const STATUS_ONLY = argv.includes('--status');
const DRY = argv.includes('--dry') || STATUS_ONLY;
const PASS = process.env.FLOP_KPASS || '';

const die = (msg) => { console.error('ERROR: ' + msg); process.exit(1); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// --- dependency: di-resolve lewat nama paket supaya file ini bisa disalin ke
// mesin lain. Nama ekspor beda antar versi SDK, jadi dicoba berurutan.
let connectFlopApi, Keyring;
const errors = [];
for (const spec of ['@flop-labs/sdk', '@flop-labs/sdk/dist/connect.js']) {
  try {
    const mod = await import(spec);
    connectFlopApi = mod.connectFlopApi || mod.default?.connectFlopApi;
    if (connectFlopApi) break;
  } catch (e) { errors.push(`${spec}: ${e.message.slice(0, 60)}`); }
}
if (!connectFlopApi) {
  die('butuh @flop-labs/cli terpasang (npm i @flop-labs/cli).\n  ' + errors.join('\n  '));
}
for (const spec of ['@polkadot/keyring', '@polkadot/keyring/index.js']) {
  try {
    const mod = await import(spec);
    Keyring = mod.Keyring || mod.default?.Keyring;
    if (Keyring) break;
  } catch (e) { /* coba berikutnya */ }
}
if (!Keyring) die('butuh @polkadot/keyring (biasanya ikut @flop-labs/cli)');

async function connect() {
  for (let i = 1; i <= 5; i++) {
    try {
      return await connectFlopApi(RPC, undefined, {});
    } catch (e) {
      console.log(`   connect ${i}/5 gagal: ${String(e.message).slice(0, 70)}`);
      await sleep(6000);
    }
  }
  die('RPC tidak bisa dihubungi: ' + RPC);
}

async function openChannels(agent) {
  // Reader kadang balas HTML/429 -> retry, jangan percaya sekali baca.
  for (let i = 1; i <= 5; i++) {
    try {
      const res = await fetch(`${READER}/api/compute-channels?agent=${agent}`,
        { headers: { 'user-agent': 'flop-recover' } });
      const j = await res.json();
      if (!Array.isArray(j.data)) throw new Error('bentuk balasan tak dikenal');
      return j.data.filter((c) => c.status === 'open');
    } catch (e) {
      console.log(`   reader ${i}/5 gagal: ${String(e.message).slice(0, 70)}`);
      await sleep(6000);
    }
  }
  die('reader tidak bisa dibaca');
}

function loadSigner(keystorePath, expected) {
  if (!PASS) die('set FLOP_KPASS (password keystore) atau pakai --status');
  const kr = new Keyring({ type: 'ed25519' });
  const pair = kr.addFromJson(JSON.parse(readFileSync(keystorePath, 'utf8')));
  pair.decodePkcs8(PASS);
  if (expected && pair.address !== expected) {
    die(`alamat keystore (${pair.address}) != --agent (${expected})`);
  }
  return pair;
}

(async () => {
  const api = await connect();

  // Alamat bisa datang dari keystore, jadi --agent opsional saat menembak.
  let agent = AGENT;
  if (!agent && !STATUS_ONLY) {
    agent = JSON.parse(readFileSync(KEYSTORE, 'utf8')).address;
  }
  if (!agent) die('pakai --agent <ss58> (wajib untuk --status)');

  console.log(`agent : ${agent}`);
  const SELFTEST = argv.includes('--selftest');
  console.log(`mode  : ${SELFTEST ? 'SELFTEST (nol tx)' : DRY ? 'CEK SAJA (nol tx)' : 'TIMEOUT + REFUND'}`);

  const chans = await openChannels(agent);
  console.log(`channel open: ${chans.length}`);

  // --selftest: buktikan keystore + password bisa dibuka, tanpa menyentuh chain.
  // Berguna saat tidak ada channel nyangkut sehingga jalur tanda tangan tidak
  // pernah teruji (kesalahan password baru ketahuan saat panik).
  if (argv.includes('--selftest')) {
    const pair = loadSigner(KEYSTORE, agent);
    const sig = pair.sign(new TextEncoder().encode('flop-recover-selftest'));
    console.log(`\nSELFTEST OK — keystore terbuka, alamat ${pair.address}`);
    console.log(`  tanda tangan contoh: 0x${Buffer.from(sig).toString('hex').slice(0, 32)}…`);
    console.log(`  saldo cek: ${READER}/api/accounts/${agent}`);
    process.exit(0);
  }

  if (!chans.length) {
    console.log('\nTidak ada escrow nyangkut. Selesai.');
    process.exit(0);
  }

  const pair = DRY ? null : loadSigner(KEYSTORE, agent);
  const blockNow = (await api.query.system.number()).toNumber();
  console.log(`block now   : ${blockNow}`);

  let refunded = 0, skipped = 0, failed = 0;

  for (const c of chans) {
    const ch = (await api.query.computeChannel.channels(c.channelId)).toJSON();
    const esc = Number(BigInt(ch.escrow)) / 1e18;
    const age = blockNow - ch.openedAt;
    const maxDur = ch.sla?.maxDuration ?? 0;
    const isOpen = ch.state && Object.prototype.hasOwnProperty.call(ch.state, 'open');

    console.log(`\n${c.channelId.slice(0, 16)}…  escrow ${esc} FLOP`);
    console.log(`  openedAt ${ch.openedAt}  umur ${age}  maxDuration ${maxDur}`);

    if (!isOpen) { console.log('  lewati: on-chain sudah tidak open'); skipped++; continue; }
    if (age <= maxDur) {
      console.log(`  lewati: belum lewat maxDuration (kurang ${maxDur - age} blok ≈ ${Math.ceil((maxDur - age) * 6 / 60)} menit)`);
      skipped++;
      continue;
    }
    if (DRY) { console.log('  ELIGIBLE untuk timeout (refund ' + esc + ' FLOP)'); continue; }

    try {
      const tx = api.tx.computeChannel.timeout(c.channelId);
      const info = await tx.paymentInfo(pair.address);
      console.log(`  fee ${info.partialFee.toHuman()}`);
      let done;
      const finished = new Promise((r) => { done = r; });
      await tx.signAndSend(pair, ({ status, dispatchError, txHash }) => {
        if (dispatchError) {
          const m = api.registry.findMetaError(dispatchError.asModule);
          console.log(`  DITOLAK ${m.section}.${m.method}: ${m.docs.join(' ').slice(0, 140)}`);
          failed++; done();
        } else if (status.isInBlock || status.isFinalized) {
          const at = status.isInBlock ? status.asInBlock.toHex() : status.asFinalized.toHex();
          console.log(`  OK tx ${txHash.toHex()} blok ${at}`);
          refunded++; done();
        }
      });
      await Promise.race([finished, sleep(90_000)]);
    } catch (e) {
      console.log('  ERROR ' + String(e.message).slice(0, 160));
      failed++;
    }
  }

  console.log(`\nringkas: refund ${refunded} · lewati ${skipped} · gagal ${failed}`);
  if (refunded) {
    console.log('Cek saldo 1-2 blok kemudian. Escrow kembali ke free balance.');
  }
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
