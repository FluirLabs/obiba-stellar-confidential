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
SIZES = (8,)
HEAD = ["c_spend_x", "c_spend_y", "y_x", "y_y", "addr_f", "k_aud_s_x", "k_aud_s_y", "c_spend_new_x", "c_spend_new_y",
        "r_e_x", "r_e_y", "b_tilde", "sigma", "b_tilde_aud_s", "r_tilde_aud_s", "statement"]
LINES = ["pvk_x", "pvk_y", "k_aud_r_x", "k_aud_r_y", "c_transfer_x", "c_transfer_y", "v_tilde", "sigmas",
         "v_tilde_aud_r", "r_tilde_aud_r", "v_tilde_aud_s", "line_tags"]
PRIVATE = ["sk", "v", "r", "r_e"]
PRIVATE_LINES = ["amounts", "salts", "data"]
FRESH = "fresh"


class BatchError(Exception):
    pass


def size_of(k):
    k = int(k)
    if k not in SIZES:
        raise BatchError(f"unsupported batch size {k}")
    return k


def layout(k):
    names = [(n, None) for n in PRIVATE]
    names += [(n, k) for n in PRIVATE_LINES]
    names += [(n, None) for n in HEAD]
    names += [(n, k) for n in LINES]
    return names


def argument(value):
    if value == FRESH:
        return hex(field())
    return value if value.startswith("0x") else hex(int(value))


def generate(k, inputs):
    if len(inputs) != 8 + 6 * k:
        raise BatchError(f"expected {8 + 6 * k} inputs, got {len(inputs)}")
    tag = f"batch{k}_{os.getpid()}"
    prover = f"Prover_{tag}"
    toml = GEN / f"batch_transfer_{k}" / f"{prover}.toml"
    witness = GEN / "target" / f"gen_{tag}.gz"
    write_private(toml, "inputs = [" + ",".join(f'"{v}"' for v in inputs) + "]\n")
    try:
        result = subprocess.run(
            [NARGO, "execute", "--package", f"gen_batch_transfer_{k}", "--prover-name", prover, f"gen_{tag}"],
            cwd=GEN, capture_output=True, text=True, check=True,
        )
    finally:
        toml.unlink(missing_ok=True)
        witness.unlink(missing_ok=True)
    values = re.findall(r"0x[0-9a-fA-F]+|-?\d+", result.stdout.split("Circuit output:", 1)[1])
    params = {}
    i = 0
    for name, width in layout(k):
        if width is None:
            params[name] = values[i]
            i += 1
        else:
            params[name] = values[i:i + width]
            i += width
    if i != len(values):
        raise BatchError(f"generator returned {len(values)} values, layout expects {i}")
    return params


def recipient_open(vk, r_e_x, r_e_y, sigma, v_tilde):
    tag = f"open_{os.getpid()}"
    prover = f"Prover_{tag}"
    toml = GEN / "recipient_open" / f"{prover}.toml"
    witness = GEN / "target" / f"gen_{tag}.gz"
    write_private(toml, "inputs = [" + ",".join(f'"{v}"' for v in [vk, r_e_x, r_e_y, sigma, v_tilde]) + "]\n")
    try:
        result = subprocess.run(
            [NARGO, "execute", "--package", "gen_recipient_open", "--prover-name", prover, f"gen_{tag}"],
            cwd=GEN, capture_output=True, text=True, check=True,
        )
    finally:
        toml.unlink(missing_ok=True)
        witness.unlink(missing_ok=True)
    amount, blinding = re.findall(r"0x[0-9a-fA-F]+|-?\d+", result.stdout.split("Circuit output:", 1)[1])
    return {"amount": amount, "r_transfer": blinding}


def toml_value(value):
    if isinstance(value, list):
        return "[" + ", ".join(f'"{v}"' for v in value) + "]"
    return f'"{value}"'


def prove(k, inputs):
    params = generate(k, inputs)
    tag = f"batch{k}_{os.getpid()}"
    prover = f"Prover_{tag}"
    toml = OBIBA / f"batch_transfer_{k}" / f"{prover}.toml"
    witness = OBIBA / "target" / f"w_{tag}.gz"
    write_private(toml, "".join(f"{name} = {toml_value(params[name])}\n" for name, _ in layout(k)))
    try:
        subprocess.run(
            [NARGO, "execute", "--package", f"circuit_batch_transfer_{k}", "--prover-name", prover, f"w_{tag}"],
            cwd=OBIBA, capture_output=True, text=True, check=True,
        )
    finally:
        toml.unlink(missing_ok=True)
    try:
        with tempfile.TemporaryDirectory() as out:
            prover_guard.run_bb(os.environ["BB"], os.environ["SRS"], [
                "prove", "-s", "ultra_honk", "--oracle_hash", "keccak", "--zk",
                "-b", str(OBIBA / "target" / f"circuit_batch_transfer_{k}.json"), "-w", str(witness), "-o", out])
            proof = Path(out, "proof").read_bytes().hex()
            public_inputs = Path(out, "public_inputs").read_bytes().hex()
    finally:
        witness.unlink(missing_ok=True)
    public = {name: params[name] for name in HEAD + LINES}
    return {"params": public, "proof": proof, "public_inputs": public_inputs}


def vk_path(k):
    return ROOT / "testdata" / "vks" / f"batch_transfer_{k}.vk.bin"


def pinned_vk(k):
    for line in (ROOT / "testdata.sha256").read_text().splitlines():
        digest, name = line.split()
        if name.removeprefix("./") == f"vks/batch_transfer_{k}.vk.bin":
            return digest
    raise BatchError(f"no pinned digest for batch_transfer_{k}")


def check_vk(k):
    digest = hashlib.sha256(vk_path(k).read_bytes()).hexdigest()
    if digest != pinned_vk(k):
        raise BatchError(f"verification key does not match testdata.sha256: {vk_path(k)}")


def write_vk(k):
    with tempfile.TemporaryDirectory() as out:
        prover_guard.run_bb(os.environ["BB"], os.environ["SRS"], [
            "write_vk", "-s", "ultra_honk", "--oracle_hash", "keccak",
            "-b", str(OBIBA / "target" / f"circuit_batch_transfer_{k}.json"), "-o", out])
        data = Path(out, "vk").read_bytes()
    vk_path(k).write_bytes(data)
    return {"vk": str(vk_path(k)), "sha256": hashlib.sha256(data).hexdigest()}


def main():
    try:
        prover_guard.check_bb(os.environ["BB"])
        prover_guard.check_srs(os.environ["SRS"])
    except (prover_guard.GuardError, KeyError) as error:
        print(f"prover check failed: {error}", file=sys.stderr)
        raise SystemExit(1)
    command = sys.argv[1]
    try:
        if command == "open":
            print(json.dumps(recipient_open(*[argument(a) for a in sys.argv[2:7]])))
            return
        k = size_of(sys.argv[2])
        if command == "vk":
            result = write_vk(k)
        elif command == "prove":
            check_vk(k)
            result = prove(k, [argument(a) for a in sys.argv[3:]])
        else:
            raise BatchError(f"unknown command {command}")
    except (BatchError, subprocess.CalledProcessError) as error:
        print(f"batch proof failed: {error}", file=sys.stderr)
        raise SystemExit(1)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
