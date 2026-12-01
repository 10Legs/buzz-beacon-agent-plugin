#!/usr/bin/env python3
"""Convert a Nostr public key from npub (bech32) to the 64-character hex form that config.json wants.

  python3 tools/npub_to_hex.py npub1...
"""
import sys

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def npub_to_hex(npub: str) -> str:
    npub = npub.strip().lower()
    hrp, sep, data = npub.rpartition("1")
    if hrp != "npub" or not sep or any(c not in CHARSET for c in data):
        raise ValueError("not an npub")
    vals = [CHARSET.index(c) for c in data]
    hrp_exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    if _polymod(hrp_exp + vals) != 1:
        raise ValueError("bad npub checksum (a typo?)")
    bits, acc, out = 0, 0, []
    for v in vals[:-6]:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if len(out) != 32:
        raise ValueError("an npub holds 32 bytes")
    return bytes(out).hex()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        print(npub_to_hex(sys.argv[1]))
    except ValueError as e:
        sys.exit(f"error: {e}")
