import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prover_guard
from witness_gen import GEN, NARGO, ROOT, field, write_private

OBIBA = ROOT / "circuits" / "obiba"
PRIVATE = ["sk_new", "v", "r", "r_e"]
PUBLIC = ["c_spend_x", "c_spend_y", "_y_x", "_y_y", "addr_f", "_acct_f", "_epoch", "k_aud_s_x", "k_aud_s_y",
          "y_new_x", "y_new_y", "pvk_new_x", "pvk_new_y", "c_spend_new_x", "c_spend_new_y", "sigma", "b_tilde",
          "r_e_x", "r_e_y", "b_tilde_aud_s", "r_tilde_aud_s"]
FRESH = "fresh"
VK = ROOT / "testdata" / "vks" / "rekey.vk.bin"
CIRCUIT = OBIBA / "target" / "circuit_rekey.json"


class RekeyError(Exception):
    pass


def argument(value):
    if value == FRESH:
        return hex(field())
    return value if value.startswith("0x") else hex(int(value))


def generate(inputs):
    if len(inputs) != 11:
        raise RekeyError(f"expected 11 inputs, got {len(inputs)}")
    tag = f"rekey_{os.getpid()}"
    prover = f"Prover_{tag}"
    toml = GEN / "rekey" / f"{prover}.toml"
    witness = GEN / "target" / f"gen_{tag}.gz"
    write_private(toml, "inputs = [" + ",".join(f'"{v}"' for v in inputs) + "]\n")
    try:
        result = subprocess.run(
            [NARGO, "execute", "--package", "gen_rekey", "--prover-name", prover, f"gen_{tag}"],
            cwd=GEN, capture_output=True, text=True, check=True,
        )
    finally:
        toml.unlink(missing_ok=True)
        witness.unlink(missing_ok=True)
    values = re.findall(r"0x[0-9a-fA-F]+|-?\d+", result.stdout.split("Circuit output:", 1)[1])
    names = PRIVATE + PUBLIC
    if len(values) != len(names):
        raise RekeyError(f"generator returned {len(values)} values, layout expects {len(names)}")
    return dict(zip(names, values))


def prove(inputs):
    params = generate(inputs)
    tag = f"rekey_{os.getpid()}"
    prover = f"Prover_{tag}"
    toml = OBIBA / "rekey" / f"{prover}.toml"
    witness = OBIBA / "target" / f"w_{tag}.gz"
    write_private(toml, "".join(f'{name} = "{params[name]}"\n' for name in PRIVATE + PUBLIC))
    try:
        subprocess.run(
            [NARGO, "execute", "--package", "circuit_rekey", "--prover-name", prover, f"w_{tag}"],
            cwd=OBIBA, capture_output=True, text=True, check=True,
        )
    finally:
        toml.unlink(missing_ok=True)
    try:
        with tempfile.TemporaryDirectory() as out:
            prover_guard.run_bb(os.environ["BB"], os.environ["SRS"], [
                "prove", "-s", "ultra_honk", "--oracle_hash", "keccak", "--zk",
                "-b", str(CIRCUIT), "-w", str(witness), "-o", out])
            proof = Path(out, "proof").read_bytes().hex()
            public_inputs = Path(out, "public_inputs").read_bytes().hex()
    finally:
        witness.unlink(missing_ok=True)
    public = {name.lstrip("_"): params[name] for name in PUBLIC}
    return {"params": public, "proof": proof, "public_inputs": public_inputs}


def pinned():
    for line in (ROOT / "testdata.sha256").read_text().splitlines():
        digest, name = line.split()
        if name.removeprefix("./") == "vks/rekey.vk.bin":
            return digest
    raise RekeyError("no pinned digest for rekey")


def check_vk():
    if hashlib.sha256(VK.read_bytes()).hexdigest() != pinned():
        raise RekeyError(f"verification key does not match testdata.sha256: {VK}")


def write_vk():
    with tempfile.TemporaryDirectory() as out:
        prover_guard.run_bb(os.environ["BB"], os.environ["SRS"], [
            "write_vk", "-s", "ultra_honk", "--oracle_hash", "keccak", "-b", str(CIRCUIT), "-o", out])
        data = Path(out, "vk").read_bytes()
    VK.write_bytes(data)
    return {"vk": str(VK), "sha256": hashlib.sha256(data).hexdigest()}


def main():
    try:
        prover_guard.check_bb(os.environ["BB"])
        prover_guard.check_srs(os.environ["SRS"])
    except (prover_guard.GuardError, KeyError) as error:
        print(f"prover check failed: {error}", file=sys.stderr)
        raise SystemExit(1)
    try:
        if sys.argv[1] == "vk":
            result = write_vk()
        elif sys.argv[1] == "prove":
            check_vk()
            result = prove([argument(a) for a in sys.argv[2:]])
        else:
            raise RekeyError(f"unknown command {sys.argv[1]}")
    except (RekeyError, subprocess.CalledProcessError) as error:
        print(f"rekey proof failed: {error}", file=sys.stderr)
        raise SystemExit(1)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
