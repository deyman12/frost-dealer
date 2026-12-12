"""FROST Dealer CLI: k-of-n threshold Schnorr.

split: dealer splits a group secret into shares with
       Feldman commitments for share verification.
sign:  any k shares produce one Schnorr signature
       under the group key.
"""
import argparse
import hashlib
import json
import secrets
import sys

from frost_dealer.crypto_shim import N, point_mul
from frost_dealer.threshold import (schnorr_verify,
                                    split_secret,
                                    threshold_sign,
                                    verify_share)


def enc_point(point):
    x, y = point
    return (bytes([2 | (y & 1)]) +
            x.to_bytes(32, "big")).hex()


def dec_point(text):
    from frost_dealer.crypto_shim import P
    raw = bytes.fromhex(text)
    x = int.from_bytes(raw[1:], "big")
    y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
    if (y & 1) != (raw[0] & 1):
        y = P - y
    return x, y


def split(threshold, count, secret=None):
    secret = secret or (secrets.randbelow(N - 1) + 1)
    coeffs = [secrets.randbelow(N - 1) + 1
              for _ in range(threshold - 1)]
    shares, commitments = split_secret(
        secret, threshold, count, coeffs)
    return {
        "group_pubkey": enc_point(point_mul(secret)),
        "threshold": threshold,
        "commitments": [enc_point(c) for c in commitments],
        "shares": [{"index": i, "secret": format(s, "064x")}
                   for i, s in shares],
    }


def sign(message: bytes, share_dicts: list,
         group_pubkey_hex: str) -> dict:
    shares = [(d["index"], int(d["secret"], 16))
              for d in share_dicts]
    nonces = [secrets.randbelow(N - 1) + 1
              for _ in shares]
    r_point, s = threshold_sign(
        message, shares, nonces,
        dec_point(group_pubkey_hex))
    return {"r": enc_point(r_point),
            "s": format(s, "064x")}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="frost-dealer")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("split")
    sp.add_argument("--threshold", type=int, required=True)
    sp.add_argument("--count", type=int, required=True)
    si = sub.add_parser("sign")
    si.add_argument("message")
    si.add_argument("shares_file",
                    help="JSON from split (edit down to "
                         "the shares you hold)")
    v = sub.add_parser("verify")
    v.add_argument("message")
    v.add_argument("group_pubkey")
    v.add_argument("r")
    v.add_argument("s")
    args = parser.parse_args(argv)
    if args.cmd == "split":
        print(json.dumps(split(args.threshold, args.count),
                         indent=2))
        print("distribute shares, then delete this output: "
              "the dealer knew the whole secret",
              file=sys.stderr)
        return 0
    message = hashlib.sha256(args.message.encode()).digest()
    if args.cmd == "sign":
        with open(args.shares_file) as f:
            data = json.load(f)
        commitments = [dec_point(c)
                       for c in data["commitments"]]
        for share in data["shares"]:
            ok = verify_share(
                (share["index"], int(share["secret"], 16)),
                commitments)
            if not ok:
                print(f"share {share['index']} fails "
                      "Feldman verification",
                      file=sys.stderr)
                return 1
        print(json.dumps(sign(message, data["shares"],
                              data["group_pubkey"]),
                         indent=2))
        return 0
    ok = schnorr_verify(message, dec_point(args.group_pubkey),
                        dec_point(args.r), int(args.s, 16))
    print("valid" if ok else "INVALID")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
