---
title: PQ Stealth Account Bootstrap
description: Stealth outputs as never-onchain accounts bound to a PQ key, spent first by one EIP-8141 frame tx that deploys, verifies and sweeps
author: Sirius (@siriusthemaster)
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

Protocol verifier instead of a contract verifier. In our runs an SLH-DSA-SHA2-128s verification in a contract costs 767k to 894k gas, and forged signatures burn 806k to 855k gas before reverting. Neither fits a 100k or 300k validation budget. On hegota-devnet-0 on 15 December 2026 we sent 38 SLH-DSA cases (32 valid, 6 forged or malformed) as contract-verified proof frames to the public RPC at validation budgets of 100,000, 300,000, 1,043,100 and 2,000,000: 152 sends, and none of them was included on chain. At 300,000, 1,043,100 and 2,000,000, 27 of the 38 responses at each budget list all seven client families (geth, reth, nethermind, erigon, ethrex, besu, nimbus-eth1) rejecting the transaction at the mempool, and the other 11 carry only the top-level error txErrorVerifyGasExceeded. At 100,000, 37 were rejected and one (a valid case) returned a hash but never appeared on chain. The leanSPHINCS protocol verifier is priced at 21,200 gas‡.

### Gas

Figures come from a specification, a public receipt or our own measurements. The measured rows of this table are from hegota-devnet-0 (chain id 705632405), run on 15 December 2026 with a fresh devnet key. The first spend of this ERC was measured on 16 December 2026 and has its own section below. Every transaction hash can be opened in the Dora explorer of the devnet (`https://dora.hegota-devnet-0.ethpandaops.io/tx/<hash>`).

| Item | Gas | Source |
| --- | --- | --- |
| `LEANSPHINCS_VERIFIER` proof frame, proof of 5,746 octets | 21,300† | frame receipt of the first spend below (EIP-8141 price 21,200 plus 100 warm access) |
| `VERIFY` frame of the account (self verify, approve) | 5,293 | same frame receipts |
| `SENDER` frame, value transfer to an existing account | 3,000 | same |
| Whole frame transaction with those three frames, transfer to an existing account | 385,184† | tx `0x07bca45e7307f34a83d773454dc785b63dd924cfd8d74891c34e4300fe92c9da` |
| The same frame transaction sweeping to a fresh address | 568,976† | tx `0x0597268b690b3eca9351d353d11bb3d6a2dd0e714e25f9154131c06025b0a059` |
| State gas of creating a new account ([EIP-8037](./eip-8037.md)) | 183,600 | state gas of the sweep frame receipt, 1,530 x 120 octets |
| ERC-5564 payment of ETH to a fresh address, type 2 | 204,600 | tx `0xe62c403dbd591455c3094270a4f8cea8558720a6d81c32d4e97f27c31c6e6f7f` |
| ERC-5564 announcement, scheme 3 | 105,368 | tx `0x78672347023e4c09454cb8b0d3932eb86bcb465abf334f5856ab1eb18f21fc59` |
| [EIP-7851](./eip-7851.md) migration of a stealth EOA, type 4 | 178,040 | tx `0x14ded70badc3be8e5634774b7336bde05370c2037fe068cfce1933b42034feb4` |
| ERC-6538 registration of a 1,250-octet meta-address, once per recipient | 4,563,581 | tx `0x2d91b3ff33aa4097a11fc73582fba284f3466811a6a377b230c76ce3a912d755` |
| SLH-DSA-SHA2-128s verification in a contract | 767,000 to 894,000 | our measurements, pq-measure |
| `SECP256K1_VERIFIER` proof frame (`MODE_AND`) | 3,100 | devnet, block 16569, tx `0x916e3beb0cd4b1ec43a30364bf89d80808ede4913c0b6a828cea2f2cd4ffdf4a` (EIP-8141 price 3,000 plus 100 warm access) |
| `MAX_VERIFY_GAS` (validation prefix, proofs included) | 100,000 | EIP-8141 (300,000 under discussion) |
| `MAX_VERIFY_STATE_GAS` | 500,000 | EIP-8141 |

Reading the 385,184. It is not the cost of verification. Of it, 367,744† gas (95.5%†) is the calldata floor on the 5,746-octet† proof (64 gas per octet), 17,440 is the floor on the other frame bytes plus the 12,000 base, and the leanSPHINCS verification, 21,300†, sits on the standard side and adds nothing on top of the floor. The transaction pays the floor, because the floor is higher than the standard side (intrinsic plus frame execution), which comes to about 140,570† gas. The sweep to a fresh address costs 183,792 more (568,976† - 385,184†), and 183,600 of that is the state gas of creating the new account, as the sweep frame receipt shows. The remaining 192 gas is the floor on three more octets, because the swept value of the second transaction takes 8 octets and that of the first 5 (64 gas per octet). Quote the 385,184† together with this explanation. It falls with the proof size, for example under aggregation, not with the verification price.

Receipts. The top-level `status` of a frame transaction is not part of the EIP-8141 receipt and different clients report it differently: the same receipt read 40 times through the public RPC returned 0x1 in 22 reads and 0x0 in 18, with every frame status 0x1. A status of 0x0 on the top level is not a failure. Tooling SHOULD derive success from the frame receipts.

What the measurement covers. The measured spend starts from a stealth EOA that was migrated by EIP-7851 (code `0xef0101` plus a template that holds `keccak256(pk)` in slot 0). It has the same proof frame, `VERIFY` frame and `SENDER` frame as the self-paid layout of this ERC, and no `deploy` frame and no paymaster. So today a recipient pays 178,040 for the migration and 385,184† for the spend, 563,224† in two transactions, and the migration needs a secp256k1 signature that reveals the one-time public key. This ERC replaces the migration with a `deploy` frame inside the spend, which is measured in the next section. For an output funded with ETH, the 183,600 state gas of creating the account is already paid by the sender in the payment (204,600 is 21,000 plus 183,600).

Estimates quoted on the PQAI call of 15 December 2026: Vitalik estimated account creation at about 200k after Glamsterdam, a verification of about 20k after aggregation and about 300k before it, with [EIP-8288](./eip-8288.md) covering accounts not yet onchain. These are stated estimates, not measurements. The measured account creation is 183,600, and the measured verification today is 21,300† per proof frame, unaggregated.

The validation prefix of the measured spend (proof 21,300† plus `VERIFY` 5,293, 26,593† gas) is far below 100,000. The prefix of `MODE_PQ` with the factory call fits as well: it used 36,999† gas (see M2 and M3 below).

### First spend with the `deploy` frame

Measured on hegota-devnet-0 (chain id 705632405) on 16 December 2026, blocks 16525 to 16614, with fresh devnet keys. The account is a measurement build written for these runs, not the reference account, and it has not been reviewed. Its init code is 237 octets and its runtime code 226 octets. State gas depends on that length, so these results are not results for the final reference account. The hash of `ACCOUNT_INITCODE_PREFIX` in this build is `0xc0037922731a9050799ff10c8a2212eea06fe86620c6ed2a1be1954c92d19f28`. The tool, receipts and raw RPC answers are in the repository `siriusthemaster/erc8441-hegota-lifecycle` on GitHub.

| Case | Gas of the transaction | Validation prefix, execution gas used | State gas of the `deploy` frame | Block | Transaction |
| --- | --- | --- | --- | --- | --- |
| Factory call by another account, `A` never held ETH | 572,164 | does not apply | 529,380 | 16525 | `0x12963a26ece30cd8199c15a19aeeef8f254eaabc060212b29a14a971e0526457` |
| Self paid, `MODE_PQ` | 757,716† | 36,999† | 345,780 | 16527 | `0x2e49d68139f36c19795846a81021df832caeaf76326ad5c2e4e1fdc920182396` |
| Self paid, `MODE_AND` | 768,084† | 40,141† | 345,780 | 16569 | `0x916e3beb0cd4b1ec43a30364bf89d80808ede4913c0b6a828cea2f2cd4ffdf4a` |
| Sponsored, `MODE_PQ`, `A` held 1,000 wei | 770,068† | 48,703† | 345,780 | 16602 | `0x9e9808c7282cf937394c796b83e7844d4a06f2496d0cc7fb7edc41bc7e91fa32` |
| Sponsored, `MODE_PQ`, `A` held nothing | 948,164† | 48,703† | 529,380 | 16607 | `0xb7491d89960a4f56e561ee715925830893c1d25bfcf6b06af80d64c46567bd9f` |
| Sponsored, `MODE_AND`, `A` held ETH | 780,436† | 51,845† | 345,780 | 16614 | `0xc508a96a6e941afacf22f983a37658221b7dd5f1604f36f6cf2ff2f8d3037536` |

Execution gas per frame in these transactions: leanSPHINCS proof 21,300†, secp256k1 proof 3,100 (for `MODE_AND`, and for the signature of the sponsor), `deploy` 15,310, `VERIFY` of the account 389 in `MODE_PQ` and 431 in `MODE_AND`, `pay` 8,604, and `user_op` 12,295 for one ETH transfer or 170 for an empty batch. The `deploy` frame used 15,310 in every case. All frame statuses are 0x1.

Repeat outputs. The method below asks for three outputs per case. These are the outputs that exist, all on hegota-devnet-0 and read from their receipts; a case with one output has its repeats marked as not measured yet.

| Case | Outputs | Gas of the transaction on each | Blocks | Transactions |
| --- | --- | --- | --- | --- |
| Self paid, `MODE_PQ` (M2) | 4 | 757,716† on all four | 16527 (16 Dec), 17321 (16 Dec), 21428 (17 Dec), 21576 (17 Dec) | `0x2e49d68139f36c19795846a81021df832caeaf76326ad5c2e4e1fdc920182396`, `0x03cab5630b15e988e27469277ab08378739998ec9a5660007c6cb325c631a694`, `0x720eff1d6da20c34c322410a0fe39e1c4ca2910fc42df257ac9b9b503d90e28a`, `0xbb793b0494c5e4d66cbada84c678ffe013417e00d889bf18d301a5f413e4e197` |
| ERC-5564 payment of ETH to a fresh address, type 2 | 3 | 204,600 on all three | 8472 (15 Dec), 21427 (17 Dec), 21574 (17 Dec) | `0xe62c403dbd591455c3094270a4f8cea8558720a6d81c32d4e97f27c31c6e6f7f`, `0x5c3fbaf6eb122def3787b6c343295a1bb3b1a5d53ae47b5f0bc37cbcbd1320e7`, `0x75cc30061e098061e741b7fbc6dd4d9bf796a4bec7c7f051c0804b30653d4857` |
| Factory call by another account, `A` never held ETH (M1) | 1 | 572,164 | 16525 | repeats not measured yet |
| Self paid, `MODE_AND` (M5) | 1 | 768,084† | 16569 | repeats not measured yet |
| Sponsored, `MODE_PQ`, `A` held 1,000 wei (M4) | 1 | 770,068† | 16602 | repeats not measured yet |
| Sponsored, `MODE_PQ`, `A` held nothing (M4) | 1 | 948,164† | 16607 | repeats not measured yet |
| Sponsored, `MODE_AND`, `A` held ETH (M4) | 1 | 780,436† | 16614 | repeats not measured yet |
| Spend of a migrated stealth EOA, transfer to an existing account | 1 | 385,184† | 8510 (15 Dec) | repeats not measured yet |
| The same spend sweeping to a fresh address | 1 | 568,976† | 8512 (15 Dec) | repeats not measured yet |

The M2 repeats are the control runs of the third party, born-PQ and PQ-to-PQ measurements below and in the same repository. All four used the same account build, and every frame status is 0x1. The M6 and "sender deploys" cases below already have three outputs each.

Reading the 757,716†. It is the calldata floor of 411,936† plus 345,780 of state gas for the code of the account. The execution gas of the frames adds nothing on top of the floor. The migration and spend measured above cost 563,224† in two transactions, so with this build the single first spend costs 194,492† gas more. What it saves is the second transaction and the secp256k1 signature before the spend, not gas. The state gas falls by 1,530 for each octet of runtime code that the reference account saves.

Limits of the validation prefix. Self-paid first spends were sent to the public RPC with prefix execution limits that sum to four values:

| Sum of the limits | Answer of the public RPC | On chain |
| --- | --- | --- |
| 100,000 | accepted | block 16529, tx `0x436038bf826c867dfd4fe1666e1dd3c729fb79f65abbe23e21b1eaacd3cb79ed`, 36,999† used |
| 100,001 | "frame transaction validation prefix exceeds the node verification budget" | not included within 45 seconds, tx `0x65c9158b4fe1981fe924b6b05dce7fd5c02de77ea89a2479b32dfb0bb805cf3a` |
| 300,000 | "txErrorVerifyGasExceeded" | not included within 45 seconds, tx `0x34e26b29b22111db3fa77f95ef88a92b0402d651ccd540538a6cb186688336a7` |
| 300,001 | "frame validation exceeds gas limit" | not included within 45 seconds, tx `0xf6783be7b330ce1873365cdc467732ad0dfc8a283b9b24a4a34032f9382a96d0` |

So 100,000 was the cap in force on that day.

State gas above the cap. The sponsored spend of an output that held nothing declared a state limit of 529,380 in its prefix, above `MAX_VERIFY_STATE_GAS`, and was still included (block 16607). The devnet did not enforce that cap for this transaction. Wallets should not rely on it.

Paymaster. The sponsored cases use one instance of the reference paymaster source of EIP-8141, compiled for these runs. Whether its code is the one clients recognize as canonical is not confirmed.

Receipts of the `deploy` frame. Clients report its gas differently. For the self-paid transaction in block 16527, one answer of the public RPC gave `gasUsed` as 361,090, which is execution plus state, and another gave 15,310 with the state gas in its own field. Tooling should read the state gas field before it adds or compares frame gas.

### Measurement plan

This section says what is measured and how, so that the numbers can be checked, and which parts are still open.

What the specifications already fix. These values are calculated from EIP-8037 and EIP-8141, not measured. `L` is the length of the account's runtime code in octets, which is not final because the reference account is TBD.

| Item | Calculated value | Source |
| --- | --- | --- |
| State gas of the `deploy` frame, `A` held ETH before | `1,530 x L` | EIP-8037, code deposit at an existing account |
| State gas of the `deploy` frame, `A` never held ETH | `1,530 x (L + 120)` | EIP-8037, code deposit plus new account |
| Largest `L` within `MAX_VERIFY_STATE_GAS`, `A` held ETH before | 326 octets | 1,530 x 326 = 498,780 |
| Largest `L` within `MAX_VERIFY_STATE_GAS`, `A` never held ETH | 206 octets | 1,530 x (206 + 120) = 498,780 |

The last row matters for the sponsored layout: an output that received only tokens has no account yet, so its `deploy` frame also pays for the account. A reference account longer than 206 octets could not make a sponsored first spend of such an output through the public mempool where the current cap is enforced. The measurement build has 226. Both caps apply to the sum of the declared frame limits of the validation prefix, not to the gas used.

Runs. All on hegota-devnet-0 (chain id 705632405) with fresh devnet keys.

| Run | Setup | Values to report | Result |
| --- | --- | --- | --- |
| M1 | A `DEFAULT` frame of another account calls `FACTORY` for an `A` that never held ETH | execution gas of the factory call; state gas of code plus account | execution 15,310, state 529,380 (code 345,780, account 183,600), one output, block 16525 |
| M2 | Self-paid first spend, `MODE_PQ`, `A` funded with ETH | execution and state gas of every frame; gas of the whole transaction | transaction 757,716†, prefix 36,999†, block 16527; frames above |
| M3 | M2 with the execution limits of the validation prefix summing to 100,000, 100,001, 300,000 and 300,001 | accepted or rejected by the public RPC; included or not | 100,000 accepted and included in block 16529; 100,001, 300,000 and 300,001 rejected by the RPC and not included |
| M4 | Sponsored first spend through the canonical paymaster, `A` holds only tokens | as M2, plus the `pay` and `post_op` frames and the state gas limits of the prefix | measured without tokens: blocks 16602 and 16607; a token-only output, the reimbursement and `post_op` are not measured yet |
| M5 | M2 in `MODE_AND` | as M2, plus the secp256k1 proof frame | transaction 768,084†, secp256k1 proof frame 3,100, block 16569 |
| M6 | M2 after a third party deployed `A`, so without the `deploy` frame | as M2; the difference to M2 is the full cost of deploying inside the spend | owner spend 392,288† on three outputs, prefix 21,689† of a 27,300 limit; difference to M2 365,428; blocks 17321 to 17338, see below |

Method.

1. M1, M2, M4, M5 and M6 are each repeated for at least three different outputs. A value that differs between repeats is reported as a range with its cause. M2 now has four outputs with the same value and M6 has three (see Repeat outputs). This is still open for M1, M4 and M5: their results above are single transactions per case. Only the execution gas of the `deploy` frame was read on more outputs, with the same value on all seven. M6 was run on three funded outputs and one empty output.
2. Gas is read from the frame receipts (`gas_used.execution` and `gas_used.state`), and success from the frame statuses, not from the top-level `status`.
3. The whole transaction is reported next to its calldata floor. The floor is expected to bind as in the measured spend, and the `deploy` frame adds its data (`salt || initcode`) to it. State gas is paid on top of the floor.
4. Each result names the length and hash of the runtime code, the hash of `initcode`, the client version, the block and the transaction hash. State gas depends on `L`, so a result for another account is not a result for the reference account.
5. The state gas of the `deploy` frame is compared with the calculated value. A difference is reported, not corrected. In the runs so far it equals the calculated value for `L` = 226 in both cases.
6. A run that is rejected or not included is reported as such, with the answer of the RPC.

The 5,293 gas of the `VERIFY` frame above is that of the EIP-7851 template. The account of this ERC checks `key_id` and the claim in its own code, and its `VERIFY` frame used 389 gas in `MODE_PQ` and 431 in `MODE_AND` in the measurement build.

### Spend after a third party deploy (M6)

Measured on hegota-devnet-0 (chain id 705632405) on 16 December 2026, blocks 17319 to 17338, with the measurement build of the account (226 octets of runtime code). The other account that calls `FACTORY` was the account that funded the run, not an independent party. Its deploys are type 2 transactions, whose receipts do not split execution and state gas.

| Case | Step | Gas of the transaction | Validation prefix, execution gas used / limit | Block | Transaction |
| --- | --- | --- | --- | --- | --- |
| Control (M2) | Self paid first spend with the `deploy` frame | 757,716† | 36,999† / 43,588 | 17321 | `0x03cab5630b15e988e27469277ab08378739998ec9a5660007c6cb325c631a694` |
| Output 1 | Factory call by another account, `A` holds 0.05 ETH | 377,118 | does not apply | 17323 | `0x374e57030ae7d944d6936cd4c73e40af6d2587eb6fc955a880158646cb23efac` |
| Output 1 | Owner spend, no `deploy` frame | 392,288† | 21,689† / 27,300 | 17325 | `0x2bcc615efb09b3f312b820f434e2a0375cf2ec48c46851716f07f3e83e190ac9` |
| Output 2 | Factory call by another account, `A` holds 0.05 ETH | 377,118 | does not apply | 17327 | `0xa1fc6918c0ad196b1eb41ca2869d4a0248778cfb024da55a2932568d84d67049` |
| Output 2 | Owner spend, no `deploy` frame | 392,288† | 21,689† / 27,300 | 17329 | `0xcd02791c4a8fd68fabd133f2a36c9ece97d7320285b3c407fd796c4119a54af3` |
| Output 3 | Factory call by another account, `A` holds 0.05 ETH | 377,118 | does not apply | 17331 | `0xb2e7cbb0818ec38ffb404f99fc54dad08e940f1c9d5bf149cf378ddecbca990f` |
| Output 3 | Owner spend, no `deploy` frame | 392,288† | 21,689† / 27,300 | 17333 | `0x998f2ed6f44dbc85582fc3f965f37ae680d190b5f9f8d7c37fe3382f8748f7f2` |
| Empty output | Factory call by another account, `A` holds nothing | 560,718 | does not apply | 17334 | `0x1847ee863580c1fc09c8e7c242f5fd392f6f42298bbcc7bfba9c86624e4bab76` |
| Empty output | Payment to the deployed `A` | 21,041 | does not apply | 17336 | `0xf46128d0c315fe24f8704145af473331e8e039f7cb147ee165b092db8799bdb8` |
| Empty output | Owner spend, no `deploy` frame | 392,288† | 21,689† / 27,300 | 17338 | `0x46038d824c2b2168b302df8448455a4285d8acbc42622a22aa0b3b156e185ad3` |

Frames of the four owner spends, the same in all, all status 0x1: leanSPHINCS proof 21,300†, `VERIFY` 389, `user_op` 12,295, state gas 0.

Reading the 365,428. The owner spend costs 365,428 less than the control (757,716† minus 392,288†): 345,780 of state gas for the code, which the account that deploys pays instead, and 19,648 of calldata floor on the `deploy` frame data. The factory call for an output that holds nothing costs 183,600 more than for a funded output (560,718 minus 377,118), the state gas of the new account. Factory calls with a zero octet in the salt were 12 gas cheaper in other runs, so 377,118 is not a constant. The tool, receipts and raw RPC answers are in the repository `siriusthemaster/erc8441-hegota-lifecycle`, folder `runs/20261216T211158Z-pqsab-third-party`.

### Sender deploys and funds `A` (measured alternative)

This ERC says the sender MUST NOT deploy `A`. To show what that rule costs and buys, one run measured the opposite: the sender calls `FACTORY` with the payment as value, so `A` is deployed and funded in one call, and the recipient's first spend has no `deploy` frame. Measured on hegota-devnet-0 on 17 December 2026, blocks 21427 to 21437, with the same measurement build. The sender was the account that funded the run.

| Case | Step | Gas of the transaction | Block | Transaction |
| --- | --- | --- | --- | --- |
| Control (this ERC) | Payment to the counterfactual `A` | 204,600 | 21427 | `0x5c3fbaf6eb122def3787b6c343295a1bb3b1a5d53ae47b5f0bc37cbcbd1320e7` |
| Control (this ERC) | First spend with the `deploy` frame | 757,716† | 21428 | `0x720eff1d6da20c34c322410a0fe39e1c4ca2910fc42df257ac9b9b503d90e28a` |
| Output 1 | Factory call by the sender with 0.05 ETH | 566,706 | 21429 | `0xdb81e373980553b2c20488b87991047c8f089577b3bdd58c50d41ad35599f541` |
| Output 1 | First spend, no `deploy` frame | 392,288† | 21431 | `0x9db880c41a6ef00a8957c96be69dff205fe863db62e1c2e478ed1ab216e3691e` |
| Output 2 | Factory call by the sender with 0.05 ETH | 566,706 | 21432 | `0x7307ff3523860bde1875356fa1214a14fe3e6c22dbbe09bb768362fdafe79da8` |
| Output 2 | First spend, no `deploy` frame | 392,288† | 21434 | `0x7b87e19a870b9352e380c120aa6e7967ff3edcd89ec7c6b51a03fe4ed58a2ffc` |
| Output 3 | Factory call by the sender with 0.05 ETH | 566,718 | 21435 | `0x9221bcfead280140c688d1c00d108e4a1debe0bbb63b74fd2826296ef38b0b8d` |
| Output 3 | First spend, no `deploy` frame | 392,288† | 21437 | `0x35b17aa8b12b6df128c78d8dc50afb88df29d5d75b6b101eaddee5915559d859` |

Payment plus first spend: 962,316† under this ERC and 958,994† when the sender deploys (output 1). The sender pays 362,106 more and the recipient 365,428 less. The totals are about the same; the cost moves from recipient to sender. In return the code, and with it `key_id`, is on chain while the output is unspent, which links the output to the meta-address before the spend. That is the reason for the rule. The third factory call was 12 gas more than the other two, probably a zero octet in the salt (not checked). Files: same repository, folder `runs/20261217T105630Z-pqsab-born-pq`.

### Rows that need a rerun after EIPs PR 12932

Every gas value marked † comes from a transaction or prefix that carries a leanSPHINCS proof frame of the devnet build of 15 to 17 December 2026: a 5,746-octet proof at 21,200 gas plus 100 warm access. ethereum/EIPs PR 12932, open at the time of writing, changes leanSPHINCS to a 40-octet public key and a 40-octet message, a proof input of 6,854 octets and a price of 23,500 gas. Those values are not valid under it and need a rerun once the devnet follows it. Calculated, not measured: the proof input grows by 1,108 octets, which adds 70,912 gas of calldata floor (64 gas per octet), and the proof frame adds 2,300 gas of execution to the validation prefix. Under the PR the verifier takes the 40-octet public key itself instead of a hash, so the definition of `claim_key`, and with it the meta-address length, needs review too.

Marks. † is a measured value, or a value calculated from measured values, that includes a leanSPHINCS proof frame. ‡ is a leanSPHINCS price taken from a specification, which the PR changes to 23,500. Two kinds of value depend on leanSPHINCS without a mark:

- Differences of two † values whose transactions carry the same proof frame, such as the 365,428 of M6 and the 362,106 and 365,428 of the sender deploy comparison. Both sides move by the same amount while the calldata floor binds, so they are expected to stay. A rerun confirms or corrects that.
- Definitions that depend on the public key: `claim_key` as `keccak256(pk)` in Meta-address, the 1303-octet meta-address length, which stays only while `claim_key` keeps 32 octets, and the proof frame data `pk || sig` in First spend.

The leanSPHINCS public keys in the test vectors of the PQ Stealth Key Derivation ERC come from the same devnet build (36 octets) and need to be regenerated as well. The seeds there do not change.

Values that carry no leanSPHINCS proof stay as measured: payments, announcements, the registration, the EIP-7851 migration, the factory calls, the secp256k1 proof frame and all state gas values.

## Backwards Compatibility

This is a new `schemeId`. Existing schemes, registries and announcers are unchanged. Senders need to support a meta-address of 1303 octets and must not assume the stealth address is an EOA. Wallets and exchanges that send to a contract address that has no code yet need checking.

## Test Cases

Measured on hegota-devnet-0 on 15 December 2026, from a stealth address of ERC-8441 scheme 3 migrated with EIP-7851 (so without the `deploy` frame): a leanSPHINCS proof frame, a `VERIFY` that approves, and a `SENDER` transfer were included with all frame statuses 0x1 (receipts in Gas). An ECDSA transaction from the same stealth key was not included after the migration (nonce unchanged), and the account code and `slot0 = keccak256(pk)` matched the key derived from the recipient seed.

To be run with the ecrecover lockout harness (repository `siriusthemaster/ecrecover-lockout-harness` on GitHub) on hegota-devnet-0 once a reference account exists. Cases 2, 3, 6 and 10 have first results with the measurement build of the Gas section, noted below. No result is claimed yet for the others:

1. Address derivation: fixed `ss`, meta-address and `initcode` give a fixed `A` (vector to be published with the reference account).
2. Self-paid first spend: proof, deploy, `self_verify`, sweep. Expected: included, `A` deployed, balance swept. Measurement build: included in block 16527 with code at `A` and an ETH transfer out of `A`, tx `0x2e49d68139f36c19795846a81021df832caeaf76326ad5c2e4e1fdc920182396`.
3. Sponsored first spend with the canonical paymaster and a token-only output. Expected: included, paymaster reimbursed from the sweep. Measurement build: a sponsored spend of an output that held nothing was included in block 16607, tx `0xb7491d89960a4f56e561ee715925830893c1d25bfcf6b06af80d64c46567bd9f`. The token and the reimbursement are not measured yet.
4. Forged leanSPHINCS signature. Expected: the transaction is invalid at the proof frame and never reaches the account.
5. Wrong `claim_key` (valid signature under another key). Expected: `VERIFY` reverts on the `key_id` check, transaction invalid.
6. `MODE_AND` without the secp256k1 claim. Expected: invalid. Measurement build: the RPC returned the hash `0x3c4e6cd4c6651ef010d95559575b7498242c90bf80915a117e3a67fedcb0663a` without an error, the transaction was not included within 90 seconds, and `A` has no code.
7. Third party deploys `A` first. Expected: harmless, the recipient spends with the basic prefix. Measurement build: three outputs deployed by another account, each spent by its owner without a `deploy` frame, all frame statuses 0x1 (M6 below).
8. Pre-break ECDSA attacker with `k_spend + t`. Expected: cannot spend in `MODE_PQ` or `MODE_AND`.
9. The account never calls `ecrecover`, so [EIP-8151](./eip-8151.md) does not change its behaviour (harness lockout cases).
10. Validation prefix gas against 100,000 and 300,000 caps, with the factory call included. Measurement build: 36,999† used; a limit sum of 100,000 is accepted, 100,001 and 300,000 are not (see Gas).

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
