// Adds leanSPHINCS public keys to vectors.json using the spamoor leanpk helper (devnet verifier parameters).
// LEANPK must point to a helper that prints {"pk":..., "keccakPk":...} for a seed file (spamoor txtypes/leansphincs, commit e6bc9fb).
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
const LEANPK = process.env.LEANPK;
const v = JSON.parse(readFileSync(process.argv[2], 'utf8'));
for (const c of v) {
  writeFileSync('/tmp/lean.seed', c.leansphincs_seed_32);
  const o = JSON.parse(execFileSync(LEANPK, ['/tmp/lean.seed']).toString());
  c.leansphincs_pk = o.pk; c.leansphincs_keccak_pk = o.keccakPk;
}
writeFileSync(process.argv[3], JSON.stringify(v, null, 2) + '\n');
