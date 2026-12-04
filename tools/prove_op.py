import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prover_guard
import witness_gen
from witness_gen import GEN, OZ, circuit_params, field, run_generator, write_witness

BB = os.environ["BB"]
SRS = os.environ["SRS"]
KEY_FIELDS = ["sk", "y_x", "y_y", "vk", "pvk_x", "pvk_y", "dvk"]
FRESH = "fresh"


def generate(program, fields, inputs):
    original = witness_gen.circuit_params
    witness_gen.circuit_params = lambda circuit: fields if circuit == program else original(circuit)
    try:
        row = run_generator(program, [inputs], f"{program}_{os.getpid()}")[0]
    finally:
        witness_gen.circuit_params = original
    return dict(zip(fields, row))


def keys(sk, addr_f, op_i):
    return generate("keys", KEY_FIELDS, [sk, addr_f, op_i])


def spend_r(vk, sigma):
    return generate("spend_r", ["r"], [vk, sigma])


def audit_open(k_aud, r_e_x, r_e_y, sigma, v_tilde_aud_r, v_tilde_aud_s):
    return generate("audit_open", ["recipient_amount", "sender_amount"],
                    [k_aud, r_e_x, r_e_y, sigma, v_tilde_aud_r, v_tilde_aud_s])


def checkpoint_open(k_aud, r_e_x, r_e_y, sigma, b_tilde_aud_s, b_tilde, r_tilde_aud_s, vk):
    return generate("checkpoint_open", ["auditor_balance", "auditor_blinding", "wallet_balance"],
                    [k_aud, r_e_x, r_e_y, sigma, b_tilde_aud_s, b_tilde, r_tilde_aud_s, vk])


def prove(circuit, inputs):
    tag = f"op_{circuit}_{os.getpid()}"
    values = run_generator(circuit, [inputs], tag)[0]
    witness = write_witness(circuit, values, tag)
    with tempfile.TemporaryDirectory() as out:
        try:
            prover_guard.run_bb(BB, SRS, ["prove", "-s", "ultra_honk", "--oracle_hash", "keccak", "--zk",
                                          "-b", str(OZ / "target" / f"circuit_{circuit}.json"), "-w", str(witness), "-o", out])
        finally:
            witness.unlink()
        proof = Path(out, "proof").read_bytes().hex()
        public_inputs = Path(out, "public_inputs").read_bytes().hex()
    return {"params": dict(zip(circuit_params(circuit), values)), "proof": proof, "public_inputs": public_inputs}


def argument(value):
    if value == FRESH:
        return hex(field())
    return value if value.startswith("0x") else hex(int(value))


def main():
    try:
        prover_guard.check_bb(BB)
        prover_guard.check_srs(SRS)
        prover_guard.check_vk_files()
    except prover_guard.GuardError as error:
        print(f"prover check failed: {error}", file=sys.stderr)
        raise SystemExit(1)
    command = sys.argv[1]
    args = [argument(a) for a in sys.argv[2:]]
    commands = {"keys": keys, "spend_r": spend_r, "audit_open": audit_open, "checkpoint_open": checkpoint_open}
    result = commands[command](*args) if command in commands else prove(command, args)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
