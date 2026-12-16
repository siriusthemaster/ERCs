---
title: PQ Stealth Account Bootstrap
description: Stealth outputs as never-onchain accounts bound to a PQ key, spent first by one EIP-8141 frame tx that deploys, verifies and sweeps
author: Tom Max (@siriusthemaster)
discussions-to: https://ethereum-magicians.org/t/pq-stealth-account-bootstrap-spend-a-stealth-address-with-one-frame-transaction-draft-erc/30803
status: Draft
type: Standards Track
category: ERC
created: 2026-12-15
requires: 1014, 5564, 7997, 8141, 8441
---

## Abstract

This ERC defines an [ERC-5564](./eip-5564.md) `schemeId` whose stealth output is a counterfactual contract account instead of an EOA. The address is a `CREATE2` address under the [EIP-7997](./eip-7997.md) factory, and its init code commits to a post-quantum key identifier `key_id = keccak256(verifier || claim_key)` taken from the recipient's meta-address. Payment discovery reuses the hybrid ML-KEM-768 and secp256k1 announcement layer of [ERC-8441](./eip-8441.md) unchanged. The sender only transfers and announces. Nothing is deployed, stored or signed for the output until the recipient spends it. The first spend is a single [EIP-8141](./eip-8141.md) frame transaction that proves a signature in a `PROOF` frame (for example with the leanSPHINCS protocol verifier), deploys the account in a `deploy` frame, approves in a `VERIFY` frame and sweeps in a `SENDER` frame. It matches one of the four validation prefixes the EIP-8141 public mempool recognizes, either paid by the output itself or by the canonical paymaster.

## Motivation

ERC-8441 protects the announcement layer of stealth payments against a quantum adversary, and states that spending stays on secp256k1: each output is an EOA whose key is `k_spend + t`. Once secp256k1 falls, every unspent output whose one-time public key can be recomputed is at risk, and no later rule can tell the recipient from the attacker unless a PQ key was bound to the output before the break.

Binding a PQ key to an existing EOA output needs a signature by that output (a registry write, a 7702 authorization, or the set-key operation proposed for the EIP-8141 default code in ethereum/EIPs pr 12803). That signature reveals the one-time public key, which scheme 3 otherwise keeps behind the address hash until the output is spent. The only binding that needs no signature is the address itself. This ERC makes the address commit to the PQ key.

EIP-8141 makes this practical. It recognizes a `deploy` frame through a deterministic factory in its public mempool rules, it has protocol verifiers for leanSPHINCS and secp256k1 with fixed gas, and it lets the canonical paymaster pay for an account that holds no ETH. Hegotá devnet-0 runs these rules today. Earlier designs either derive the account address through an agreed factory and have the sender deploy or validate the account when it pays, so a fresh account also incurs deployment cost (schemeId 6 in the ethresear.ch series by namnc, which keeps the spending construction abstract), or use an in-contract SLH-DSA verifier at about 0.8M gas per spend, which does not fit the account abstraction limits of today. This ERC takes the schemeId 6 flow (KEM discovery, account address as stealth address, a PQ verification key bound to it) and makes the deployment part of the recipient's first spend.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### Constants

| Name | Value |
| --- | --- |
| `SCHEME_ID` | TBD (a new ERC-5564 `schemeId`) |
| `FACTORY` | `0x4e59b44847b379578588920cA78FbF26c0B4956C` (EIP-7997) |
| `DS_SALT` | `"PQSAB/salt/v1"` (ASCII) |
| `MODE_PQ` | `0x01`, a spend needs the PQ claim only |
| `MODE_AND` | `0x02`, a spend needs the PQ claim and a secp256k1 claim by the one-time key |
| `ACCOUNT_INITCODE_PREFIX` | TBD, fixed bytes of the reference account (see Account) |

`LEANSPHINCS_VERIFIER` and `SECP256K1_VERIFIER` are the protocol verifier addresses of EIP-8141.

### Meta-address

```
meta = meta_8441 || verifier || claim_key || mode
```

- `meta_8441` is the 1250-octet ERC-8441 meta-address `spending_pk || viewing_pk_ec || ek`.
- `verifier` (20 octets) is a protocol verifier address of EIP-8141, or of a later EIP that adds one. It MUST NOT be `SECP256K1_VERIFIER`.
- `claim_key` (32 octets) is the key of the claim under that verifier. For `LEANSPHINCS_VERIFIER` it is `keccak256(pk)` of the recipient's leanSPHINCS public key.
- `mode` (1 octet) is `MODE_PQ` or `MODE_AND`.

The meta-address is 1303 octets and is registered through [ERC-6538](./eip-6538.md) under `SCHEME_ID`. Define `key_id = keccak256(verifier || claim_key)`, the same key identifier format as ethereum/EIPs pr 12803. Keys SHOULD be derived as in the PQ Stealth Key Derivation ERC, with the PQ key as a component of the spending node.

### Sending

1. The sender computes `ss`, `t`, the view tag and `ct` exactly as ERC-8441 Sections 2.3 to 2.5 specify for schemeId 3, from `meta_8441`.
2. `ec_addr = addr(spending_pk + t*G)`, the one-time EOA address ERC-8441 would use. It is used only in `MODE_AND` and is otherwise set to 20 zero octets.
3. `salt = keccak256(ascii(DS_SALT) || ss)`.
4. `initcode = ACCOUNT_INITCODE_PREFIX || key_id || mode || ec_addr`.
5. `A = address(keccak256(0xff || FACTORY || salt || keccak256(initcode))[12:])`, as [EIP-1014](./eip-1014.md).
6. The sender transfers the asset to `A` and calls the ERC-5564 announcer with `schemeId = SCHEME_ID`, `stealthAddress = A`, `ephemeralPubKey = ct`, and `metadata` whose first octet is the view tag, as ERC-8441 does.

The sender MUST NOT deploy `A`.

### Scanning

The scanner runs the ERC-8441 scan to obtain `ss` and checks the view tag, then recomputes `A` with the steps above and compares all 20 octets with `stealthAddress`. The scanner needs the tracking key and the public part of the meta-address only.

### Account

The account is deployed by `FACTORY` with `initcode`. Its runtime code holds `key_id`, `mode` and `ec_addr` as immutables and behaves as follows.

- In `VERIFY` mode, with `frame.data = verifier || claim_key` (52 octets):
  1. Revert unless `keccak256(verifier || claim_key) == key_id`.
  2. Revert unless the transaction proves the claim `(verifier, claim_key, compute_sig_hash(tx))`, as `HASCLAIM` tests it.
  3. If `mode == MODE_AND`, revert unless the transaction proves `(SECP256K1_VERIFIER, ec_addr left-padded to 32 octets, compute_sig_hash(tx))`.
  4. Call `APPROVE` with the scope given in `frame.flags`.
- In `SENDER` mode, with `resolved_target == tx.sender`, execute the calls encoded in `frame.data` (a batch of `(target, value, data)`).
- Any other call returns without effect. The account has no function that changes `key_id`, `mode` or its code. It does not call `ecrecover`.

The validation of the account reads only transaction fields, its own code and the claims of the transaction, so it meets the EIP-8141 public mempool trace rules.

### First spend

The first spend is one frame transaction with `tx.sender = A`. It MUST use one of these layouts:

Self paid (the output holds ETH):

```
proof(verifier, claim_key, pk || sig)       PROOF frame
[proof(SECP256K1_VERIFIER, ec_addr, v||r||s)]   MODE_AND only
deploy: target FACTORY, data salt || initcode   DEFAULT frame
self_verify: target A, data verifier || claim_key, APPROVE_EXECUTION_AND_PAYMENT
user_op: target A, the sweep                     SENDER frame
```

Sponsored (for example an output holding only tokens):

```
proof frames as above
deploy: target FACTORY, data salt || initcode
only_verify: target A, APPROVE_EXECUTION
pay: canonical paymaster, APPROVE_PAYMENT
user_op: target A, the sweep, including the sponsor's reimbursement
[post_op]
```

`sig` signs `compute_sig_hash(tx)`, which commits to every frame, so the destination, amount and reimbursement cannot be changed by a relayer. If `A` already has code (a third party deployed it), the `deploy` frame is omitted and the layout becomes the corresponding basic prefix. Later spends from `A`, if any, use the basic prefixes.

## Rationale

Address commitment. Substituting another PQ key changes `A`, so an attacker who breaks secp256k1, the sender who knows `ss`, or a scanner cannot take control. Nothing is signed before the break, and nothing is written per output.

Deferred deployment. Payments that are never spent never pay for a deployment, the sender's cost stays a transfer plus an announcement, and deployment is paid inside the recipient's first spend, which a paymaster can sponsor.

EIP-7997 factory. EIP-8141 recognizes a `deploy` frame through a deterministic factory, and the factory is at the same address on every chain, so a meta-address gives the same `A` on every chain.

Reuse of ERC-8441. The announcement layer, the view tag and the scanner are unchanged, so existing scanners need one new address computation, not a new KEM.

`key_id` format. Using `keccak256(verifier || claim_key)` as pr 12803 does lets wallets share code with the default-code keyed accounts if that change is adopted. The verifier is part of the commitment, so a key cannot be replayed under a weaker verifier.

`MODE_AND`. Funds move only with both a PQ and a secp256k1 signature, so a break of either scheme alone does not move them and no rule outside the account has to switch ECDSA off. The cost is liveness: both keys must be kept. Deriving both from one seed addresses that.

Protocol verifier instead of a contract verifier. In our runs an SLH-DSA-SHA2-128s verification in a contract costs 767k to 894k gas, and forged signatures burn 806k to 855k gas before reverting. Neither fits a 100k or 300k validation budget. On hegota-devnet-0 on 15 December 2026 we sent 38 SLH-DSA cases (32 valid, 6 forged or malformed) as contract-verified proof frames to the public RPC at validation budgets of 100,000, 300,000, 1,043,100 and 2,000,000: 152 sends, and none of them was included on chain. At 300,000, 1,043,100 and 2,000,000, 27 of the 38 responses at each budget list all seven client families (geth, reth, nethermind, erigon, ethrex, besu, nimbus-eth1) rejecting the transaction at the mempool, and the other 11 carry only the top-level error txErrorVerifyGasExceeded. At 100,000, 37 were rejected and one (a valid case) returned a hash but never appeared on chain. The leanSPHINCS protocol verifier is priced at 21,200 gas.

### Gas

Figures come from a specification, a public receipt or our own measurements. Measured rows are from hegota-devnet-0 (chain id 705632405), run on 15 December 2026 with a fresh devnet key, and every transaction hash can be opened in the Dora explorer of the devnet (`https://dora.hegota-devnet-0.ethpandaops.io/tx/<hash>`).

| Item | Gas | Source |
| --- | --- | --- |
| `LEANSPHINCS_VERIFIER` proof frame, proof of 5,746 octets | 21,300 | frame receipt of the first spend below (EIP-8141 price 21,200 plus 100 warm access) |
| `VERIFY` frame of the account (self verify, approve) | 5,293 | same frame receipts |
| `SENDER` frame, value transfer to an existing account | 3,000 | same |
| Whole frame transaction with those three frames, transfer to an existing account | 385,184 | tx `0x07bca45e7307f34a83d773454dc785b63dd924cfd8d74891c34e4300fe92c9da` |
| The same frame transaction sweeping to a fresh address | 568,976 | tx `0x0597268b690b3eca9351d353d11bb3d6a2dd0e714e25f9154131c06025b0a059` |
| State gas of creating a new account ([EIP-8037](./eip-8037.md)) | 183,600 | state gas of the sweep frame receipt, 1,530 x 120 octets |
| ERC-5564 payment of ETH to a fresh address, type 2 | 204,600 | tx `0xe62c403dbd591455c3094270a4f8cea8558720a6d81c32d4e97f27c31c6e6f7f` |
| ERC-5564 announcement, scheme 3 | 105,368 | tx `0x78672347023e4c09454cb8b0d3932eb86bcb465abf334f5856ab1eb18f21fc59` |
| [EIP-7851](./eip-7851.md) migration of a stealth EOA, type 4 | 178,040 | tx `0x14ded70badc3be8e5634774b7336bde05370c2037fe068cfce1933b42034feb4` |
| ERC-6538 registration of a 1,250-octet meta-address, once per recipient | 4,563,581 | tx `0x2d91b3ff33aa4097a11fc73582fba284f3466811a6a377b230c76ce3a912d755` |
| SLH-DSA-SHA2-128s verification in a contract | 767,000 to 894,000 | our measurements, pq-measure |
| `SECP256K1_VERIFIER` proof (`MODE_AND`) | 3,000 | EIP-8141 |
| `MAX_VERIFY_GAS` (validation prefix, proofs included) | 100,000 | EIP-8141 (300,000 under discussion) |
| `MAX_VERIFY_STATE_GAS` | 500,000 | EIP-8141 |

Reading the 385,184. It is not the cost of verification. Of it, 367,744 gas (95.5%) is the calldata floor on the 5,746-octet proof (64 gas per octet), 17,440 is the floor on the other frame bytes plus the 12,000 base, and the leanSPHINCS verification, 21,300, sits on the standard side and adds nothing on top of the floor. The transaction pays the floor, because the floor is higher than the standard side (intrinsic plus frame execution), which comes to about 140,570 gas. The sweep to a fresh address costs 183,792 more (568,976 - 385,184), and 183,600 of that is the state gas of creating the new account, as the sweep frame receipt shows. The remaining 192 gas is the floor on three more octets, because the swept value of the second transaction takes 8 octets and that of the first 5 (64 gas per octet). Quote the 385,184 together with this explanation. It falls with the proof size, for example under aggregation, not with the verification price.

Receipts. The top-level `status` of a frame transaction is not part of the EIP-8141 receipt and different clients report it differently: the same receipt read 40 times through the public RPC returned 0x1 in 22 reads and 0x0 in 18, with every frame status 0x1. A status of 0x0 on the top level is not a failure. Tooling SHOULD derive success from the frame receipts.

What the measurement covers. The measured spend starts from a stealth EOA that was migrated by EIP-7851 (code `0xef0101` plus a template that holds `keccak256(pk)` in slot 0). It has the same proof frame, `VERIFY` frame and `SENDER` frame as the self-paid layout of this ERC, and no `deploy` frame and no paymaster. So today a recipient pays 178,040 for the migration and 385,184 for the spend, 563,224 in two transactions, and the migration needs a secp256k1 signature that reveals the one-time public key. This ERC replaces the migration with a `deploy` frame inside the spend. The cost of that frame (the factory call, plus the state gas of the account's code, plus the state gas of the account itself if `A` held no ETH before) is not measured yet, and neither is the sponsored layout or `MODE_AND`. For an output funded with ETH, the 183,600 state gas of creating the account is already paid by the sender in the payment (204,600 is 21,000 plus 183,600).

Estimates quoted on the PQAI call of 15 December 2026: Vitalik estimated account creation at about 200k after Glamsterdam, a verification of about 20k after aggregation and about 300k before it, with [EIP-8288](./eip-8288.md) covering accounts not yet onchain. These are stated estimates, not measurements. The measured account creation is 183,600, and the measured verification today is 21,300 per proof frame, unaggregated.

The validation prefix of the measured spend (proof 21,300 plus `VERIFY` 5,293, 26,593 gas) is far below 100,000. Whether the prefix of `MODE_PQ` with the factory call also fits is to be measured before this section is final.

### Measurement plan

No `deploy` frame, sponsored or `MODE_AND` result exists yet. This section says what will be measured and how, so that the numbers can be checked when they are added.

What the specifications already fix. These values are calculated from EIP-8037 and EIP-8141, not measured. `L` is the length of the account's runtime code in octets, which is not final because the reference account is TBD.

| Item | Calculated value | Source |
| --- | --- | --- |
| State gas of the `deploy` frame, `A` held ETH before | `1,530 x L` | EIP-8037, code deposit at an existing account |
| State gas of the `deploy` frame, `A` never held ETH | `1,530 x (L + 120)` | EIP-8037, code deposit plus new account |
| Largest `L` within `MAX_VERIFY_STATE_GAS`, `A` held ETH before | 326 octets | 1,530 x 326 = 498,780 |
| Largest `L` within `MAX_VERIFY_STATE_GAS`, `A` never held ETH | 206 octets | 1,530 x (206 + 120) = 498,780 |

The last row matters for the sponsored layout: an output that received only tokens has no account yet, so its `deploy` frame also pays for the account. A reference account longer than 206 octets could not make a sponsored first spend of such an output through the public mempool at the current cap. Both caps apply to the sum of the declared frame limits of the validation prefix, not to the gas used.

Runs. All on hegota-devnet-0 (chain id 705632405) with fresh devnet keys.

| Run | Setup | Values to report | Result |
| --- | --- | --- | --- |
| M1 | A `DEFAULT` frame of another account calls `FACTORY` for an `A` that never held ETH | execution gas of the factory call; state gas of code plus account | not measured yet |
| M2 | Self-paid first spend, `MODE_PQ`, `A` funded with ETH | execution and state gas of every frame; gas of the whole transaction | not measured yet |
| M3 | M2 with the execution limits of the validation prefix summing to 100,000, 100,001, 300,000 and 300,001 | accepted or rejected by the public RPC; included or not | not measured yet |
| M4 | Sponsored first spend through the canonical paymaster, `A` holds only tokens | as M2, plus the `pay` and `post_op` frames and the state gas limits of the prefix | not measured yet |
| M5 | M2 in `MODE_AND` | as M2, plus the secp256k1 proof frame | not measured yet |
| M6 | M2 after a third party deployed `A`, so without the `deploy` frame | as M2; the difference to M2 is the full cost of deploying inside the spend | not measured yet |

Method.

1. M1, M2, M4, M5 and M6 are each repeated for at least three different outputs. A value that differs between repeats is reported as a range with its cause.
2. Gas is read from the frame receipts (`gas_used.execution` and `gas_used.state`), and success from the frame statuses, not from the top-level `status`.
3. The whole transaction is reported next to its calldata floor. The floor is expected to bind as in the measured spend, and the `deploy` frame adds its data (`salt || initcode`) to it. State gas is paid on top of the floor.
4. Each result names the length and hash of the runtime code, the hash of `initcode`, the client version, the block and the transaction hash. State gas depends on `L`, so a result for another account is not a result for the reference account.
5. The state gas of the `deploy` frame is compared with the calculated value. A difference is reported, not corrected.
6. A run that is rejected or not included is reported as such, with the answer of the RPC.

The 5,293 gas of the `VERIFY` frame above is that of the EIP-7851 template. The account of this ERC checks `key_id` and the claim in its own code, so its `VERIFY` gas is also to be measured (M2).

## Backwards Compatibility

This is a new `schemeId`. Existing schemes, registries and announcers are unchanged. Senders need to support a meta-address of 1303 octets and must not assume the stealth address is an EOA. Wallets and exchanges that send to a contract address that has no code yet need checking.

## Test Cases

Measured on hegota-devnet-0 on 15 December 2026, from a stealth address of ERC-8441 scheme 3 migrated with EIP-7851 (so without the `deploy` frame): a leanSPHINCS proof frame, a `VERIFY` that approves, and a `SENDER` transfer were included with all frame statuses 0x1 (receipts in Gas). An ECDSA transaction from the same stealth key was not included after the migration (nonce unchanged), and the account code and `slot0 = keccak256(pk)` matched the key derived from the recipient seed.

To be run with the ecrecover lockout harness (repository `siriusthemaster/ecrecover-lockout-harness` on GitHub) on hegota-devnet-0 once a reference account exists. No result is claimed yet for these:

1. Address derivation: fixed `ss`, meta-address and `initcode` give a fixed `A` (vector to be published with the reference account).
2. Self-paid first spend: proof, deploy, `self_verify`, sweep. Expected: included, `A` deployed, balance swept.
3. Sponsored first spend with the canonical paymaster and a token-only output. Expected: included, paymaster reimbursed from the sweep.
4. Forged leanSPHINCS signature. Expected: the transaction is invalid at the proof frame and never reaches the account.
5. Wrong `claim_key` (valid signature under another key). Expected: `VERIFY` reverts on the `key_id` check, transaction invalid.
6. `MODE_AND` without the secp256k1 claim. Expected: invalid.
7. Third party deploys `A` first. Expected: harmless, the recipient spends with the basic prefix.
8. Pre-break ECDSA attacker with `k_spend + t`. Expected: cannot spend in `MODE_PQ` or `MODE_AND`.
9. The account never calls `ecrecover`, so [EIP-8151](./eip-8151.md) does not change its behaviour (harness lockout cases).
10. Validation prefix gas against 100,000 and 300,000 caps, with the factory call included.

## Security Considerations

Spend-time linkability. The first spend reveals `claim_key`, which is in the recipient's registered meta-address. Outputs remain unlinkable while unspent, but a spent output is linkable to the meta-address and to other spent outputs of it. ERC-5564 schemeId 1 and ERC-8441 do not have this leak. This ERC does not fix it. A PQ signature with public key blinding that a sender can compute without being able to sign, or a proof of knowledge of the key (the HSAP construction in namnc's scheme 6), would remove it, and a later `verifier` value can carry either. Recipients who need spend-time privacy SHOULD register several meta-addresses (different `index`) or wait for such a verifier.

Linkability through the sponsor. A paymaster sees which outputs it sponsors and when. Sweeping several outputs to one destination in one transaction links them. Recipients SHOULD sweep outputs in separate transactions, MAY use the canonical paymaster rather than a party that keeps logs, and SHOULD NOT reuse a destination across outputs that must stay unlinked.

Forgery and denial of service. A forged proof makes the transaction invalid before any account code runs, and validation work is bounded by `MAX_VERIFY_GAS`. Accounts MUST NOT verify PQ signatures with contract verifiers in the validation prefix: in our runs forged SLH-DSA signatures burn 806k to 855k gas before reverting.

Before the first spend. In `MODE_PQ` a quantum adversary who recovers `k_spend` from the registry, or `t` from the announcement, still cannot spend: the account accepts only the committed PQ key. The sender and a delegated scanner know `ss` and `A` but hold no signing key.

Front-run deployment. Anyone can deploy `A`, since `initcode` is deterministic. The deployed code is the committed code, so this only saves the recipient gas.

Key loss. `key_id` is fixed by the address, so the PQ key cannot be rotated for an existing output. Losing it loses the output. In `MODE_AND`, losing either key loses the output.

Cross-chain. `A` is the same on every chain with the EIP-7997 factory. A transfer to `A` on another chain is spendable there with the same keys. The signature hash includes the chain ID, so a spend on one chain cannot be replayed on another.

Specification churn. leanSPHINCS is under audit and may change for security reasons, which would change the verifier and the public key format. EIP-8141, EIP-8151 and EIP-8288 are drafts. The frame layouts above follow the EIP-8141 text used by hegota-devnet-0 and will follow its changes.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
