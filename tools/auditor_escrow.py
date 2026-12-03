import argparse
import hashlib
import json
import os
import re
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

FR = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001


class EscrowError(Exception):
    pass


def public_point(k):
    import prove_op

    row = prove_op.keys(hex(k), "0x1", "0x1")
    return f"{int(row['y_x'], 16):064x}{int(row['y_y'], 16):064x}"


def key_id(network, auditor, auditor_id, point):
    return hashlib.sha256(f"{network}|{auditor}|{auditor_id}|{point}".encode()).hexdigest()


SCHEME = "shamir-fr-2of3-v1"


def split(k, network, auditor, auditor_id, point, holders):
    if not 0 < k < FR:
        raise EscrowError("auditor key out of range")
    if len(holders) != 3 or len(set(holders)) != 3:
        raise EscrowError("exactly three distinct holders are required")
    if not all(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", h) for h in holders):
        raise EscrowError("holder names may use only letters, digits, dashes and underscores")
    slope = secrets.randbelow(FR - 1) + 1
    kid = key_id(network, auditor, auditor_id, point)
    return [
        {"scheme": SCHEME, "threshold": 2, "key_id": kid, "network": network, "auditor": auditor,
         "auditor_id": auditor_id, "point": point, "index": x, "holder": holder,
         "share": hex((k + slope * x) % FR)}
        for x, holder in zip((1, 2, 3), holders)
    ]


def interpolate(a, b):
    xa, xb = a["index"], b["index"]
    ya, yb = int(a["share"], 16), int(b["share"], 16)
    return (ya * xb - yb * xa) * pow(xb - xa, -1, FR) % FR


def combine(shares, point_of=public_point):
    if len(shares) not in (2, 3):
        raise EscrowError("two or three shares are required")
    first = shares[0]
    for share in shares:
        if share.get("scheme") != SCHEME or share.get("threshold") != 2:
            raise EscrowError("share uses an unknown scheme")
        if share["index"] not in (1, 2, 3) or not 0 <= int(share["share"], 16) < FR:
            raise EscrowError("share index or value out of range")
        if share["key_id"] != first["key_id"] or share["point"] != first["point"]:
            raise EscrowError("shares belong to different keys")
        if key_id(share["network"], share["auditor"], share["auditor_id"], share["point"]) != share["key_id"]:
            raise EscrowError("share metadata does not match its key id")
    if len({s["index"] for s in shares}) != len(shares):
        raise EscrowError("the same share index appears twice")
    if len({s["holder"] for s in shares}) != len(shares):
        raise EscrowError("two shares come from the same holder")
    keys = {interpolate(a, b) for i, a in enumerate(shares) for b in shares[i + 1:]}
    if len(keys) != 1:
        raise EscrowError("shares disagree; at least one share was altered")
    k = keys.pop()
    if k == 0 or point_of(k) != first["point"]:
        raise EscrowError("reconstructed key does not match the registered auditor key")
    return k


def write_private(path, text):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise EscrowError(f"{path} already exists")
    with os.fdopen(fd, "w") as handle:
        handle.write(text)


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("split")
    s.add_argument("--key-file", required=True)
    s.add_argument("--network", required=True)
    s.add_argument("--auditor", required=True)
    s.add_argument("--auditor-id", type=int, required=True)
    s.add_argument("--holders", required=True)
    s.add_argument("--out-dir", required=True)
    c = sub.add_parser("combine")
    c.add_argument("--out", required=True)
    c.add_argument("shares", nargs="+")
    args = parser.parse_args()
    try:
        if args.command == "split":
            k = int(Path(args.key_file).read_text().strip(), 16)
            point = public_point(k)
            out = Path(args.out_dir)
            out.mkdir(mode=0o700, parents=True, exist_ok=True)
            for share in split(k, args.network, args.auditor, args.auditor_id, point, args.holders.split(",")):
                path = out / f"share-{share['index']}-{share['holder']}.json"
                write_private(path, json.dumps(share, indent=2) + "\n")
                print(f"wrote {path}")
        else:
            k = combine([json.loads(Path(p).read_text()) for p in args.shares])
            write_private(Path(args.out), hex(k) + "\n")
            print(f"wrote {args.out}")
    except EscrowError as error:
        print(f"escrow failed: {error}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
