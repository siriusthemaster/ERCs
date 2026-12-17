---
title: PQ Stealth Key Derivation
description: Hardened hash-only derivation of stealth spending and viewing keys per ERC-5564 schemeId, so PQ meta-addresses restore across wallets
author: Tom Max (@siriusthemaster)
discussions-to: https://ethereum-magicians.org/t/pq-stealth-key-derivation-m-5564-schemeid-role-index-draft-erc/30792
status: Draft
type: Standards Track
category: ERC
created: 2026-12-15
requires: 5564, 8441, 8517
---

## Abstract

This ERC defines how a wallet derives the secret keys of an [ERC-5564](./eip-5564.md) stealth meta-address from a BIP-39 seed, for every `schemeId`, including the hybrid post-quantum scheme of [ERC-8441](./eip-8441.md). Keys sit in a tree with the path `m / 5564 / schemeId / role / index`, where `role` separates the spending keys from the viewing keys. Every level is hardened and every step is HMAC-SHA512, with the node functions of [ERC-8517](./eip-8517.md). A node is expanded into the key material of each algorithm with HKDF and the algorithm's name. Two wallets that implement this ERC derive the same meta-address from the same phrase, and a scanning service can be given the viewing node of one meta-address without learning any spending key.

## Motivation

ERC-8441 requires that the spending seed, the viewing scalar and the ML-KEM seed are drawn independently or derived by a PRF with independent outputs, and leaves the derivation to wallets. Implementations already disagree. The namnc reference and kohaku-stealth expand a 32-byte master with `pq-stealth/keygen/v1`, `erc8441-ts` derives that master from an [ERC-8499](./eip-8499.md) application secret under its own label, and Tacit derives its stealth keys from a separate PQ identity root. A user who restores the same phrase in another wallet gets a different meta-address, and payments to the old one are not found.

Post-quantum stealth schemes make this worse: a meta-address now carries keys of several algorithms (secp256k1, ML-KEM, and for PQ spending a hash-based signature key), and each has its own seed format. The PQAI community call of 15 December 2026 discussed a standard PQ keystore and derivation for smart accounts, with SLIP-10 plus an algorithm name as one option. This ERC applies that shape to stealth keys, where a third dimension matters: the role. A spending key and a viewing key of the same scheme must come from different subtrees, so that the viewing subtree can be delegated.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### Notation

- `a || b` is the concatenation of octet strings.
- `I2OSP(n, l)` and `OS2IP(x)` are as in RFC 8017.
- `be16(x)` is the 2-octet big-endian encoding of `x`.
- `HMAC-SHA512(key, data)` is HMAC (RFC 2104) with SHA-512.
- `HKDF-Expand(prk, info, L)` is the expand step of HKDF (RFC 5869) with SHA-256.
- `n` is the order of the secp256k1 group.

### Constants

| Name | Value |
| --- | --- |
| `MASTER_KEY_DOMAIN` | `"Ethereum PQ seed"` (ASCII, 16 octets), as in ERC-8517 |
| `STEALTH_PURPOSE` | `5564` |
| `HARDENED_OFFSET` | `2**31` |
| `ROLE_SPEND` | `0` |
| `ROLE_VIEW` | `1` |

### Seed

The `seed` is the 64-octet BIP-39 seed of the mnemonic and passphrase (PBKDF2-HMAC-SHA512, 2048 iterations), with the same rules as ERC-8517. A seed that does not come from a mnemonic MUST have 16 to 64 octets and SHOULD carry at least 256 bits of entropy.

### Nodes

`master(seed)` and `child(node, index)` are the functions of ERC-8517:

```
master(seed):
    I = HMAC-SHA512(MASTER_KEY_DOMAIN, seed)
    return (I[0:32], I[32:64])

child((key, chain_code), index): // 0 <= index < HARDENED_OFFSET
    I = HMAC-SHA512(chain_code, 0x00 || key || I2OSP(index + HARDENED_OFFSET, 4))
    return (I[0:32], I[32:64])
```

Every child is hardened. These are the master and hardened child functions of SLIP-10 with the curve string `"Ethereum PQ seed"`, so a SLIP-10 implementation that accepts a custom curve string and hardened indices only computes the same nodes. No step uses elliptic-curve arithmetic.

### Path

The stealth node of `schemeId`, `role` and `index` is the node at

```
m / STEALTH_PURPOSE / schemeId / role / index
```

- `schemeId` is the ERC-5564 `schemeId` of the meta-address. It MUST satisfy `1 <= schemeId < HARDENED_OFFSET`.
- `role` is `ROLE_SPEND` or `ROLE_VIEW`. Other values are reserved. An implementation MUST refuse a role it does not support.
- `index` selects one meta-address among several of the same scheme, `0 <= index < HARDENED_OFFSET`. Wallets SHOULD use indices in order from 0. The same `index` MUST be used for the spending and the viewing node of one meta-address.

Paths are written without the `'` marker, as in ERC-8517: every index is hardened.

### Algorithm components

The key material of algorithm `alg` at a node `(key, chain_code)` is

```
component(key, alg, L) = HKDF-Expand(key, ascii(alg) || be16(L), L)
```

`alg` is one of the names below. Another ERC MAY add a name. A name MUST change whenever the map from the component to the key pair changes.

| `alg` | `L` | Key pair |
| --- | --- | --- |
| `secp256k1` | 48 | `sk = (OS2IP(component) mod (n - 1)) + 1`, `pk = sk * G` |
| `ML-KEM-768` | 64 | `(d, z) = (component[0:32], component[32:64])`, `(ek, dk) = ML-KEM.KeyGen_internal(d, z)` (FIPS 203 Algorithm 16) |
| `ML-KEM-1024` | 64 | as `ML-KEM-768`, with ML-KEM-1024 |
| `SLH-DSA-SHA2-128s` | 48 | `SK.seed, SK.prf, PK.seed` = the three 16-octet thirds in this order (the same cut as ERC-8499), `slh_keygen_internal` (FIPS 205 Algorithm 18) |
| `leanSPHINCS` | 32 | `S = component`, the uniform 32-octet seed of `keygen(S, b)` in the leanSPHINCS specification referenced by [EIP-8141](./eip-8141.md). The pruning profile `b` and the parameter set belong to the verifier the public key is meant for, not to the derivation. |

The names in this table are labels of the HKDF `info` of this ERC only. They are not ERC-8499 key type strings, and a key derived here is not an ERC-8499 key. A wallet MUST NOT derive an ERC-8499 key type from this tree.

A stateful signature key (XMSS, WOTS and similar) MUST NOT be derived under this ERC, for the reasons given in ERC-8499.

### Scheme profiles

A profile says which components make up the keys of a `schemeId`.

`schemeId = 1` (ERC-5564, secp256k1):

- `spending_sk = secp256k1` component of the `ROLE_SPEND` node
- `viewing_sk = secp256k1` component of the `ROLE_VIEW` node

`schemeId = 3` (ERC-8441):

```
spend_node = node(m / 5564 / 3 / 0 / index)
view_node  = node(m / 5564 / 3 / 1 / index)
spending_seed   = I2OSP(sk, 32)  where sk is the secp256k1 scalar of the secp256k1 component of spend_node
viewing_ec_seed = I2OSP(sk, 32)  where sk is the secp256k1 scalar of the secp256k1 component of view_node
kem_seed        = ML-KEM-768 component of view_node // d || z
seed_8441       = spending_seed || viewing_ec_seed || kem_seed // 128 octets, ERC-8441 Section 2.1
```

`seed_8441` is the 128-octet key generation seed of ERC-8441 and goes through that ERC's key generation unchanged. Its three parts come from distinct HKDF inputs, so they are independent as ERC-8441 requires. If `spending_seed` equals `viewing_ec_seed`, `d` or `z` (ERC-8441 Section 2.1 then fails key generation), the wallet MUST move to the next `index`. This happens with negligible probability.

A scheme with PQ spending, such as the PQ stealth account bootstrap ERC, adds its spending signature key as a further component of the `ROLE_SPEND` node, for example `leanSPHINCS`.

### Delegation

The tracking key of a meta-address (for ERC-8441: `viewing_ec || d || z`) is computed from the viewing node only. A wallet MAY give a scanning service the viewing node key, or only the tracking key. It MUST NOT give it any node on the path to a spending node.

### Keystores

A keystore of these keys SHOULD encrypt the node key of the `ROLE_SPEND` node or the BIP-39 seed, and SHOULD record the path, including `schemeId` and `role`. The container format of [ERC-2335](./eip-2335.md), as reused by [ERC-8519](./eip-8519.md), is RECOMMENDED. A keystore entry for a delegated scanner holds the `ROLE_VIEW` node key only.

## Rationale

Hash-only tree. BIP-32 non-hardened derivation needs elliptic-curve arithmetic, and a quantum adversary holding an extended public key can recover private keys below it. Every level here is hardened and HMAC-only, so breaking secp256k1 keys of the same phrase gives nothing about these nodes, and the ML-KEM and hash-based keys keep their own security.

ERC-8517 node functions. They are SLIP-10 compatible, already in an Ethereum ERC, and shared with the post-quantum validator keys of the same phrase, so one implementation covers both. The reference script reproduces ERC-8517 Test Case 0 with the same node code. Reusing `MASTER_KEY_DOMAIN` keeps one master per phrase. `STEALTH_PURPOSE` keeps the stealth subtree apart from the validator subtree under purpose 5326.

Why not only ERC-8499. ERC-8499 derives hash-based keys from a phrase with HKDF, and this ERC agrees with its goals. Since ERC-8499 added sub-roots, the stealth scheme, the role and the index could be nested sub-roots under labels of this ERC, and a viewing sub-root could be given to a scanning service in the same way as a viewing node here. The missing level is therefore not a reason for a separate tree. Two differences remain. An ERC-8499 key type describes a signature scheme and an application secret cannot seed a key type, so a stealth meta-address would need both: a key type for the PQ spending key and application secrets for the secp256k1 scalars and the ML-KEM seed. And the tree here uses the node functions of ERC-8517, which are SLIP-10 compatible and which the discussion on the community call pointed at. Defining stealth keys under ERC-8499 is a valid alternative, and the discussion should settle which of the two is preferred.

Role level. A spending key and a viewing key of one scheme must never be equal (ERC-8441 fails key generation if they are) and should be separable. Putting the role in the path makes the separation structural and lets a wallet export the viewing node alone.

Algorithm name in the HKDF info. One node can carry keys of several algorithms (ERC-8441 needs a secp256k1 viewing scalar and an ML-KEM seed from the viewing role). The name and length in `info` give each its own output and make a change of procedure a change of name.

`mod (n - 1) + 1` instead of rejection. 48 octets reduced mod `n - 1` give a bias below 2^-128 and never a zero or out-of-range scalar, so derivation never fails.

Purpose 5564. It mirrors the ERC number of stealth addresses. Before finalisation it should be checked against SLIP-0044 and SLIP-0043 for collisions.

## Backwards Compatibility

Wallets that derive ERC-8441 keys with `pq-stealth/keygen/v1` or another label get different keys from this ERC. Nothing breaks: their meta-addresses stay valid. A wallet adopting this ERC can keep scanning for the old meta-address and register the new one, or keep the old derivation for existing users. ERC-8441 key generation itself is unchanged.

## Test Cases

Computed with the reference script on Node 24.22.3 with @noble/hashes 2.5.0 (HMAC-SHA512, HKDF-SHA256, keccak256), @noble/curves 2.5.0 (secp256k1), @noble/post-quantum 0.8.0 (ML-KEM-768, SLH-DSA-SHA2-128s) and @scure/bip39. Checks performed: the BIP-39 seed of case 0 equals the published BIP-39 vector; the node functions reproduce ERC-8517 Test Case 0; `erc8441-ts` `generateKeys(seed_8441)` returns a meta-address with the keccak256 listed below; a second implementation of the nodes, HKDF and secp256k1 scalars in plain Python (`crosscheck.py`, standard library only) gives the same node keys, scalars and public keys for all four cases. The leanSPHINCS public keys are computed from the 32-octet seed with the implementation that hegota-devnet-0 uses (spamoor e6bc9fb, `txtypes/leansphincs`, 36-octet public keys). A later version of the leanSPHINCS specification may use another public key size or profile, and then the public keys change, the seeds do not. ethereum/EIPs PR 12932, open at the time of writing, moves leanSPHINCS to a 40-octet public key. Under it, the `leanSPHINCS pk` of Test Case 0, the `keccak256(leanSPHINCS pk)` of Test Cases 0 to 2 and the leanSPHINCS public keys of all four cases in `vectors.json` need to be regenerated with an implementation of the new profile. The seeds and every other value stay.

### Test Case 0, schemeId 3, index 0

```
mnemonic   = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
passphrase = ""
seed       = 5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4
master_key = 9c1e445edd9164e74e11919b06364beef722de4612ffabc9ac38bc08bd3b45b7
spend path = m/5564/3/0/0   node key = 73cba06463ff28bfd27f2cf247374ee1ffe43e4ff9086cf2e95ebcad5feab285
view path  = m/5564/3/1/0   node key = 6ecd6c95e9ec62481f15ab7601ab985eb4e1dee178e0bbe897b5506c9291ccb3
spending_sk    = adb0ebfef92a21b835f7622aea38a34ab1276048e142720db3a5607ecd363668
spending_pk    = 0226091863d41e45eede884a370ea61207454940740783d463b24f0f8ccbb3eab4
viewing_ec     = c4ec7bd4137b51332faa773ba31fc22cf2280ec1ffd29b1f8150ad82211afcfe
viewing_pk_ec  = 02380e6804c16765d59a299ec771c66e66309fb748149ea2d5dd0d1963f4161226
kem_seed (d||z)= f01eca0a347070fea73aea6c11f77b24089b36dd387795fb370b12b134b233b9d0e2e0fdd2090b59d6c29a29ed21b43b06fb1d4c76b255229d1d3800f2a92b70
keccak256(ek)  = 85e610c2ff7d49b505d4cdfdc4ca70589e93e9d35ed4b8eea478fda1eed04d3f
keccak256(meta-address, 1250 octets) = 6608689a0c25eba74ac1815ceabbd6077054d11d5c1bfbe85091d4574fee28c1
SLH-DSA-SHA2-128s component (spend) = 7a7b8ebed9b96e02026b63a9419cb5f43a175d070e5639a1f923923f2cea651838a6272ff7d945adb6bd2122a7704450
SLH-DSA-SHA2-128s pk                = 38a6272ff7d945adb6bd2122a7704450b857ddabce300965f74da135cd255196
leanSPHINCS seed (spend component) = d5aa157716678d0271e96f920e6e904b1676749305a9b005d5f37775bcc4d9d4
leanSPHINCS pk                       = 4b2e173fbd31c63f796f9f9133b0e2060d5071c0b22c7cd05f4b7c5a0aa1f3d91c7375cb
keccak256(leanSPHINCS pk)            = 4585e0d17523ef0036706a6e7b0084c0bd23ac45c7cc147092fed53f88271212
```

### Test Case 1, schemeId 3, index 1

Same phrase. Every key differs from Test Case 0.

```
spending_sk    = 185f65da3be33748680384cd64bb69a6dfe1db0353187e138640eb745582ce41
viewing_ec     = fc73779bd5695e850b163595d2a8c28e52ab73e52a0d8f1a2e949935dc34c3c0
kem_seed (d||z)= 6edb28ab360a48cb63829e25e6539cd76f1fc481df6c2a629eb6a54ca6278b0d8474de8dc9c3435e22a0b34a333e798f89c08018f69df420e4b2f3ffc97ac0d6
keccak256(meta-address) = 5ab90be8749a041b3419db326a5c2d20d446bf1579117b076f57d451c6b0e303
leanSPHINCS seed (spend component) = 3e60b1dac4c50c999591eef4ae5a84b097f25f898dda1fc15eee6f3ecff9dab4
keccak256(leanSPHINCS pk)            = f544bc69bff2c1bae04b7b5c5c4002fea09245c3b6aad3eef361bd9af4c62949
```

### Test Case 2, schemeId 3, index 0, passphrase "TREZOR"

Same phrase as ERC-8517 Test Case 0, so the master key matches that ERC.

```
master_key     = 677bd6e9a2326115c3ab6bba3b781135e055220703b4049b3a68f3b44e3bc6ce
spending_sk    = 000acfe6ded0dd5800cb9e3f952f91b4c4730904250118c552fcb48f046f4d3d
viewing_ec     = c98277cdb1eb3d0ec504d2f3505f92da27be55ffd1b20ab52ca6121132a9eac2
kem_seed (d||z)= 3122719ffcc52438e1c542a836f7a6579dcb8f7ec214a29c676015f119156aa0b3437f8732e629d3221b79ab9005a16842ca45238cffa30875c0b8c61922b838
keccak256(meta-address) = b9cfbde64f485bf51eda58dce61e2e1db3aa477f26c6746a4280a361c0a54355
leanSPHINCS seed (spend component) = 529432cbf99cbbbbf2801216c5b14e8e0c1e2f180b50ea17484c7e19c2ae81bf
keccak256(leanSPHINCS pk)            = 341a57770c0b9f2186e318f85480861893fae85f47d708a8f8ed37cec5b9cc1e
```

### Test Case 3, schemeId 1, index 0

```
mnemonic    = "legal winner thank year wave sausage worth useful legal winner thank yellow"
passphrase  = ""
spending_sk = 375fd82b4379d9f72c5b87dcd979f8cfc4759b1ad0f4fb930bdbdd1078add574
spending_pk = 0382698a2721be3fd5ed9d829a5cab0284f89b01111d8e7d72032641495a1d1cb3
viewing_sk  = e56178ec2489a8dfcef66a39ded3e7a5a45d6c755fbaad80433470687c436e2f
viewing_pk  = 030965805479d54d3903be89c65243f02d15b03383399f073606bde5320df2ed7a
```

## Reference Implementation

The directory `assets/erc-draft_pq_stealth_key_derivation/` holds `derive_vectors.mjs` (about 80 lines, Node 24, @noble/hashes, @noble/curves, @noble/post-quantum, @scure/bip39), which prints every value in Test Cases, `add_lean_pk.mjs`, which adds the leanSPHINCS public keys with a leanSPHINCS implementation, `vectors.json`, the output, and `crosscheck.py`, an independent check of nodes, HKDF, secp256k1 scalars and public keys that uses only the Python standard library. The directory is renamed to `assets/erc-XXXX` when the editors assign a number.

## Security Considerations

Viewing delegation. A scanner holding the viewing node learns which payments belong to the meta-address and their amounts, as with any ERC-5564 viewing key. Hardened derivation means it cannot compute the spending node or its siblings.

Seed compromise. Whoever holds the BIP-39 seed holds every stealth key of every scheme and index. The PQ security of the derivation rests on HMAC-SHA512 and SHA-256 and on the entropy of the seed: a 24-word mnemonic is RECOMMENDED.

Independence. Components of one node are separated only by HKDF `info`. This is sound under the usual PRF assumption on HMAC. Components of different roles come from different nodes.

Reuse across schemes. A meta-address of schemeId 1 and one of schemeId 3 from the same phrase share no key material. A wallet MUST NOT reuse a key of one scheme in another.

Stateful keys. Deriving a one-time or stateful signature key here would let a restore bring back keys that have already signed. This ERC forbids it.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
