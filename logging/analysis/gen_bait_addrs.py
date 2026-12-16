#!/usr/bin/env python3
"""Generate well-formed, uncontrolled bait addresses (BTC bech32 P2WPKH, XMR standard).
Private material is never kept: BTC uses a random hash160 (no known key); XMR keys are random
ed25519 points whose scalars are discarded immediately."""
import os

# ---- bech32 (BIP173) ----
CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def _poly(v):
    g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    c = 1
    for x in v:
        b = c >> 25
        c = (c & 0x1ffffff) << 5 ^ x
        for i in range(5):
            c ^= g[i] if (b >> i) & 1 else 0
    return c
def _hrp(h): return [ord(x) >> 5 for x in h] + [0] + [ord(x) & 31 for x in h]
def _conv(data, f, t):
    acc = bits = 0; out = []
    for v in data:
        acc = acc << f | v; bits += f
        while bits >= t:
            bits -= t; out.append(acc >> bits & (1 << t) - 1)
    if bits: out.append(acc << (t - bits) & (1 << t) - 1)
    return out
def btc_addr():
    prog = _conv(os.urandom(20), 8, 5)
    d = [0] + prog
    pm = _poly(_hrp("bc") + d + [0] * 6) ^ 1
    chk = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return "bc1" + "".join(CH[x] for x in d + chk)

# ---- keccak256 (original padding 0x01, as Monero uses) ----
RC = [0x1,0x8082,0x800000000000808a,0x8000000080008000,0x808b,0x80000001,0x8000000080008081,0x8000000000008009,
      0x8a,0x88,0x80008009,0x8000000a,0x8000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,
      0x8000000000008002,0x8000000000000080,0x800a,0x800000008000000a,0x8000000080008081,0x8000000000008080,
      0x80000001,0x8000000080008008]
ROT = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
M = (1 << 64) - 1
def _rol(x, n): return ((x << n) | (x >> (64 - n))) & M if n else x
def _f(s):
    for rc in RC:
        c = [s[x][0]^s[x][1]^s[x][2]^s[x][3]^s[x][4] for x in range(5)]
        d = [c[(x-1)%5] ^ _rol(c[(x+1)%5], 1) for x in range(5)]
        s = [[s[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0]*5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2*x+3*y)%5] = _rol(s[x][y], ROT[x][y])
        s = [[b[x][y] ^ (~b[(x+1)%5][y] & b[(x+2)%5][y]) for y in range(5)] for x in range(5)]
        s[0][0] ^= rc
    return s
def keccak256(data):
    rate = 136
    p = bytearray(data) + b"\x01"
    while len(p) % rate: p += b"\x00"
    p[-1] |= 0x80
    s = [[0]*5 for _ in range(5)]
    for off in range(0, len(p), rate):
        blk = p[off:off+rate]
        for i in range(rate // 8):
            s[i%5][i//5] ^= int.from_bytes(blk[8*i:8*i+8], "little")
        s = _f(s)
    return b"".join(s[i%5][i//5].to_bytes(8, "little") for i in range(4))

# ---- ed25519 public key from a random scalar (valid curve point) ----
P = 2**255 - 19
D = -121665 * pow(121666, P - 2, P) % P
Gy = 4 * pow(5, P - 2, P) % P
def _x(y, s):
    x2 = (y*y - 1) * pow(D*y*y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x*x - x2) % P: x = x * pow(2, (P - 1) // 4, P) % P
    return P - x if x & 1 != s else x
G = (_x(Gy, 0), Gy)
def _add(a, b):
    (x1,y1),(x2,y2) = a, b
    t = D*x1*x2*y1*y2 % P
    return ((x1*y2+x2*y1) * pow(1+t, P-2, P) % P, (y1*y2+x1*x2) * pow(1-t, P-2, P) % P)
def pubkey():
    k = int.from_bytes(os.urandom(32), "little") % (2**252)
    r, a = (0, 1), G
    while k:
        if k & 1: r = _add(r, a)
        a = _add(a, a); k >>= 1
    return (r[1] | ((r[0] & 1) << 255)).to_bytes(32, "little")

# ---- Monero base58 ----
A58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
SIZES = [0, 2, 3, 5, 6, 7, 9, 10, 11]
def _b58blk(b):
    n = int.from_bytes(b, "big"); out = ""
    while n: n, r = divmod(n, 58); out = A58[r] + out
    return out.rjust(SIZES[len(b)], "1")
def b58(data):
    return "".join(_b58blk(data[i:i+8]) for i in range(0, len(data), 8))
def xmr_addr():
    raw = b"\x12" + pubkey() + pubkey()
    return b58(raw + keccak256(raw)[:4])

if __name__ == "__main__":
    assert keccak256(b"").hex().startswith("c5d2460186f7233c927e7db2dcc703c0")
    print("BTC", btc_addr())
    x = xmr_addr()
    print("XMR", x, len(x))
