import hashlib
import sys
sys.path.insert(0, "src")
from frost_dealer.cli import dec_point, sign, split
from frost_dealer.threshold import schnorr_verify


def test_threshold_sign():
    data = split(2, 3, secret=424242)
    message = hashlib.sha256(b"hello").digest()
    result = sign(message, data["shares"][:2],
                  data["group_pubkey"])
    assert schnorr_verify(
        message, dec_point(data["group_pubkey"]),
        dec_point(result["r"]), int(result["s"], 16))
    other = sign(message, data["shares"][1:],
                 data["group_pubkey"])
    assert schnorr_verify(
        message, dec_point(data["group_pubkey"]),
        dec_point(other["r"]), int(other["s"], 16))


if __name__ == "__main__":
    import traceback
    failed = 0
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print(f"PASS {_name}")
            except Exception:
                failed += 1
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
