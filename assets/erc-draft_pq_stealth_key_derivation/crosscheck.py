#!/usr/bin/env python3
"""Independent check of vectors.json: HMAC-SHA512 nodes, HKDF-Expand-SHA256 and secp256k1 only (standard library).
Checks the BIP-39 seed, the master key, the node keys, the secp256k1 scalars and public keys,
and the 128-octet ERC-8441 seed layout (spend sk || view sk || ML-KEM-768 d||z). Usage: python3 crosscheck.py vectors.json"""
import hashlib, hmac, json, sys, unicodedata

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    if a == b: l = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else: l = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (l * l - a[0] - b[0]) % P
    return (x, (l * (a[0] - x) - a[1]) % P)

def mul(k, pt=G):
    r = None
    while k:
        if k & 1: r = add(r, pt)
        pt = add(pt, pt); k >>= 1
    return r

def compressed(pt): return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")

def master(seed):
    i = hmac.new(b"Ethereum PQ seed", seed, hashlib.sha512).digest(); return i[:32], i[32:]

def child(node, index):
    k, c = node
    i = hmac.new(c, b"\x00" + k + (index + 2**31).to_bytes(4, "big"), hashlib.sha512).digest(); return i[:32], i[32:]

def hkdf_expand(prk, info, length):
    out, t, n = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([n]), hashlib.sha256).digest(); out += t; n += 1
    return out[:length]

def comp(key, alg, length): return hkdf_expand(key, alg.encode() + length.to_bytes(2, "big"), length)
def scalar(key): return (int.from_bytes(comp(key, "secp256k1", 48), "big") % (N - 1)) + 1
h = lambda b: "0x" + b.hex()

bad = 0
for v in json.load(open(sys.argv[1])):
    seed = hashlib.pbkdf2_hmac("sha512", unicodedata.normalize("NFKD", v["mnemonic"]).encode(),
                               ("mnemonic" + unicodedata.normalize("NFKD", v["passphrase"])).encode(), 2048)
    m = master(seed)
    nodes = {}
    for role in (0, 1):
        n = m
        for i in (5564, v["schemeId"], role, v["index"]): n = child(n, i)
        nodes[role] = n
    s, w = scalar(nodes[0][0]), scalar(nodes[1][0])
    kem = comp(nodes[1][0], "ML-KEM-768", 64)
    got = {
        "bip39_seed": h(seed), "master_key": h(m[0]),
        "spend_node_key": h(nodes[0][0]), "view_node_key": h(nodes[1][0]),
        "spending_sk": h(s.to_bytes(32, "big")), "spending_pk": h(compressed(mul(s))),
        "viewing_ec_sk": h(w.to_bytes(32, "big")), "viewing_pk_ec": h(compressed(mul(w))),
        "kem_seed_d_z": h(kem),
        "erc8441_seed_128": h(s.to_bytes(32, "big") + w.to_bytes(32, "big") + kem),
        "slh_dsa_sha2_128s_seed": h(comp(nodes[0][0], "SLH-DSA-SHA2-128s", 48)),
        "leansphincs_seed_32": h(comp(nodes[0][0], "leanSPHINCS", 32)),
    }
    ok = all(got[k] == v[k] for k in got)
    bad += not ok
    print(f"schemeId {v['schemeId']} index {v['index']} passphrase {v['passphrase']!r}:", "OK" if ok else "MISMATCH " + str([k for k in got if got[k] != v[k]]))
sys.exit(1 if bad else 0)
