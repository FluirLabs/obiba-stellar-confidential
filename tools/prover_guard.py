import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = "0.87.0-libra-boundary"
PRODUCTION_BB_SHA256 = "82b2c60ace50b17a7286db6ae944c2354c0bc223d49172dc56b65a90ca47fad4"
DEVELOPMENT_BB_SHA256 = {
    "04bc64d60c04b97bc806bb500fdecf0bf928aa4ebd6c6d7c40693f6f67c469b6",
    "41cbb42c299f798047583630eae84fae56fb9d7ef747ecb1b26d67e4ba930b5d",
}
CIRCUITS = ["register", "withdraw", "transfer", "spender_transfer", "set_spender", "clawback"]
DOWNLOAD_MARKER = "obiba-srs-download-attempt"


class GuardError(Exception):
    pass


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def pinned(manifest):
    entries = {}
    for line in (ROOT / manifest).read_text().splitlines():
        digest, name = line.split()
        entries[name.removeprefix("./")] = digest
    return entries


def mode():
    value = os.environ.get("OBIBA_PROVER_MODE", "production")
    if value not in ("production", "development"):
        raise GuardError(f"OBIBA_PROVER_MODE must be production or development, not {value}")
    return value


def check_srs(srs_dir):
    srs_dir = Path(srs_dir)
    for name, digest in pinned("srs.sha256").items():
        path = srs_dir / name
        if not path.is_file():
            raise GuardError(f"SRS file missing: {path}")
        if sha256(path) != digest:
            raise GuardError(f"SRS file does not match srs.sha256: {path}")
    extra = {p.name for p in srs_dir.iterdir()} - set(pinned("srs.sha256"))
    if extra:
        raise GuardError(f"unexpected files in SRS directory: {sorted(extra)}")


def check_bb(bb):
    bb = Path(bb)
    if not bb.is_file():
        raise GuardError(f"bb not found: {bb}")
    digest = sha256(bb)
    if mode() == "production":
        if digest != PRODUCTION_BB_SHA256:
            raise GuardError(f"bb {digest} is not the Docker-built production prover {PRODUCTION_BB_SHA256}")
    elif digest not in DEVELOPMENT_BB_SHA256 | {PRODUCTION_BB_SHA256}:
        raise GuardError(f"bb {digest} is not a known libra-boundary build")
    version = subprocess.run([str(bb), "--version"], capture_output=True, text=True, env=sandbox_env()).stdout.strip()
    if version != VERSION:
        raise GuardError(f"bb reports {version!r}, expected {VERSION!r}")


def check_vk_files():
    expected = pinned("testdata.sha256")
    for circuit in CIRCUITS:
        path = ROOT / "testdata" / "vks" / f"{circuit}.vk.bin"
        if sha256(path) != expected[f"vks/{circuit}.vk.bin"]:
            raise GuardError(f"verification key does not match testdata.sha256: {path}")


def check_vks_from_bb(bb, srs_dir, circuits_dir):
    with tempfile.TemporaryDirectory() as out:
        for circuit in CIRCUITS:
            bytecode = Path(circuits_dir) / f"circuit_{circuit}.json"
            if not bytecode.is_file():
                raise GuardError(f"compiled circuit missing: {bytecode}")
            target = Path(out) / circuit
            run_bb(bb, srs_dir, ["write_vk", "-s", "ultra_honk", "--oracle_hash", "keccak", "-b", str(bytecode), "-o", str(target)])
            written = sha256(target / "vk")
            if written != sha256(ROOT / "testdata" / "vks" / f"{circuit}.vk.bin"):
                raise GuardError(f"{circuit}: bb writes a verification key that differs from the pinned key")


def sandbox_env():
    shim = Path(tempfile.gettempdir()) / f"obiba-prover-shim-{os.getuid()}"
    shim.mkdir(mode=0o700, exist_ok=True)
    curl = shim / "curl"
    script = f"#!/bin/sh\necho blocked > \"$OBIBA_GUARD_MARKER\"\necho 'SRS download blocked by prover_guard' >&2\nexit 97\n"
    if not curl.exists() or curl.read_text() != script:
        curl.write_text(script)
        curl.chmod(0o700)
    env = {k: v for k, v in os.environ.items() if k not in ("HOME", "CRS_PATH")}
    env["PATH"] = f"{shim}:/usr/bin:/bin"
    env["HOME"] = str(shim)
    return env


def bytecode_file(path, scratch):
    if not str(path).endswith(".json"):
        return path
    target = Path(scratch) / (Path(path).stem + ".gz")
    target.write_bytes(base64.b64decode(json.loads(Path(path).read_text())["bytecode"]))
    return str(target)


def run_bb(bb, srs_dir, args, check=True, check_srs_first=True):
    if check_srs_first:
        check_srs(srs_dir)
    env = sandbox_env()
    with tempfile.TemporaryDirectory() as scratch:
        marker = Path(scratch) / DOWNLOAD_MARKER
        env["OBIBA_GUARD_MARKER"] = str(marker)
        args = [bytecode_file(a, scratch) if i > 0 and args[i - 1] == "-b" else a for i, a in enumerate(args)]
        result = subprocess.run([str(bb), *args, "-c", str(srs_dir)], capture_output=True, env=env)
        if marker.exists():
            raise GuardError("bb attempted to download the SRS")
    check_srs(srs_dir)
    if check and result.returncode != 0:
        raise GuardError(f"bb {args[0]} failed: {result.stderr.decode(errors='replace').strip()[-400:]}")
    return result


def startup(bb, srs_dir, circuits_dir=None):
    check_bb(bb)
    check_srs(srs_dir)
    check_vk_files()
    if circuits_dir is not None:
        check_vks_from_bb(bb, srs_dir, circuits_dir)


def main():
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--bb", default=os.environ.get("BB"))
    parser.add_argument("--srs", default=os.environ.get("SRS"))
    parser.add_argument("--circuits", default=None)
    args = parser.parse_args()
    if not args.bb or not args.srs:
        parser.error("--bb and --srs are required")
    try:
        startup(args.bb, args.srs, args.circuits)
    except GuardError as error:
        print(f"prover check failed: {error}", file=sys.stderr)
        raise SystemExit(1)
    print(f"prover ok: {mode()} bb {sha256(args.bb)}, SRS and verification keys match")


if __name__ == "__main__":
    main()
