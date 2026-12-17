// Test vectors for draft "Stealth key derivation for PQ schemes".
// Libraries: @noble/hashes 2.5.0 (HMAC-SHA512, HKDF-SHA256, keccak), @noble/curves 2.5.0 (secp256k1),
// @noble/post-quantum 0.8.0 (ML-KEM-768, SLH-DSA-SHA2-128s), @scure/bip39 (BIP-39 seed).
import { hmac } from '@noble/hashes/hmac.js';
import { sha512, sha256 } from '@noble/hashes/sha2.js';
import { expand } from '@noble/hashes/hkdf.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { mnemonicToSeedSync } from '@scure/bip39';

const enc = new TextEncoder();
const hex = (b) => '0x' + Buffer.from(b).toString('hex');
const H = 2 ** 31;
const MASTER_KEY_DOMAIN = enc.encode('Ethereum PQ seed'); // same master as ERC-8517
const PURPOSE = 5564;
const N = secp256k1.Point.Fn.ORDER;

function master(seed) { const I = hmac(sha512, MASTER_KEY_DOMAIN, seed); return [I.slice(0, 32), I.slice(32)]; }
function child([k, c], i) {
  if (!(Number.isInteger(i) && i >= 0 && i < H)) throw new Error('index');
  const d = new Uint8Array(37); d[0] = 0; d.set(k, 1); new DataView(d.buffer).setUint32(33, i + H, false);
  const I = hmac(sha512, c, d); return [I.slice(0, 32), I.slice(32)];
}
function node(seed, path) { let n = master(seed); for (const i of path) n = child(n, i); return n; }
function info(alg, L) { const a = enc.encode(alg); const o = new Uint8Array(a.length + 3); o.set(a); new DataView(o.buffer).setUint16(a.length, L, false); o[a.length + 2] = 0; return o.slice(0, a.length + 2); }
// component = HKDF-Expand-SHA256(node_key, ascii(alg) || be16(L), L)
const comp = (key, alg, L) => expand(sha256, key, info(alg, L), L);
function scalar(key) { const okm = comp(key, 'secp256k1', 48); let x = 0n; for (const b of okm) x = (x << 8n) | BigInt(b); const s = (x % (N - 1n)) + 1n; return s; }
const be32 = (s) => { const o = new Uint8Array(32); let x = s; for (let i = 31; i >= 0; i--) { o[i] = Number(x & 255n); x >>= 8n; } return o; };

const ROLE_SPEND = 0, ROLE_VIEW = 1;
function derive(seed, schemeId, index) {
  const spendNode = node(seed, [PURPOSE, schemeId, ROLE_SPEND, index]);
  const viewNode = node(seed, [PURPOSE, schemeId, ROLE_VIEW, index]);
  const spend_sk = be32(scalar(spendNode[0]));
  const view_sk = be32(scalar(viewNode[0]));
  const kem_seed = comp(viewNode[0], 'ML-KEM-768', 64);
  const slh_seed = comp(spendNode[0], 'SLH-DSA-SHA2-128s', 48);
  const lean_seed = comp(spendNode[0], 'leanSPHINCS', 32);
  const kem = ml_kem768.keygen(kem_seed);
  const slh = slh_dsa_sha2_128s.keygen(slh_seed);
  const spend_pk = secp256k1.getPublicKey(spend_sk, true);
  const view_pk = secp256k1.getPublicKey(view_sk, true);
  const meta = new Uint8Array([...spend_pk, ...view_pk, ...kem.publicKey]);
  return {
    path_spend: 'm/' + [PURPOSE, schemeId, ROLE_SPEND, index].join('/'),
    path_view: 'm/' + [PURPOSE, schemeId, ROLE_VIEW, index].join('/'),
    spend_node_key: hex(spendNode[0]), view_node_key: hex(viewNode[0]),
    spending_sk: hex(spend_sk), spending_pk: hex(spend_pk),
    viewing_ec_sk: hex(view_sk), viewing_pk_ec: hex(view_pk),
    kem_seed_d_z: hex(kem_seed), ek_keccak256: hex(keccak_256(kem.publicKey)), ek_length: kem.publicKey.length,
    erc8441_seed_128: hex(new Uint8Array([...spend_sk, ...view_sk, ...kem_seed])),
    meta_address_keccak256: hex(keccak_256(meta)), meta_address_length: meta.length,
    slh_dsa_sha2_128s_seed: hex(slh_seed), slh_dsa_sha2_128s_pk: hex(slh.publicKey),
    leansphincs_seed_32: hex(lean_seed),
  };
}
const cases = [
  { mnemonic: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about', passphrase: '', schemeId: 3, index: 0 },
  { mnemonic: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about', passphrase: '', schemeId: 3, index: 1 },
  { mnemonic: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about', passphrase: 'TREZOR', schemeId: 3, index: 0 },
  { mnemonic: 'legal winner thank year wave sausage worth useful legal winner thank yellow', passphrase: '', schemeId: 1, index: 0 },
];
const out = cases.map((c) => { const seed = mnemonicToSeedSync(c.mnemonic, c.passphrase); return { ...c, bip39_seed: hex(seed), master_key: hex(master(seed)[0]), ...derive(seed, c.schemeId, c.index) }; });
// determinism + independence self-checks
const s0 = mnemonicToSeedSync(cases[0].mnemonic, '');
const a = derive(s0, 3, 0), b = derive(s0, 3, 0);
if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error('non-deterministic');
const vals = [a.spending_sk, a.viewing_ec_sk, a.kem_seed_d_z.slice(0, 66), '0x' + a.kem_seed_d_z.slice(66)];
if (new Set(vals).size !== 4) throw new Error('ERC-8441 independence check failed');
console.log(JSON.stringify(out, null, 2));
