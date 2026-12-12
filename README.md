# FROST Dealer

Dealer-based threshold Schnorr: split a group secret into k-of-n shares with Feldman commitments, sign with any k shares, verify one signature under the group key.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/frost-dealer.git
```

## Usage

```bash
frost-dealer split --threshold 2 --count 3 > shares.json
frost-dealer sign "release funds" shares.json
frost-dealer verify "release funds" <group-pubkey> <r> <s>
```

## Notes

- Dealer model: whoever splits knows the whole secret. For dealerless setup you want a DKG; this is the simple, auditable version.
- Shares are verified against Feldman commitments before signing, so a corrupted share is caught, not silently used.

## License

MIT
