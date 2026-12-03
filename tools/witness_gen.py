import os
import re
import secrets
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fixture_inputs import fixture_inputs, params_of, strip_comments

ROOT = Path(__file__).resolve().parent.parent
OZ = ROOT / "circuits" / "oz"
GEN = ROOT / "circuits" / "gen"
NARGO = os.environ.get("NARGO", str(Path.home() / ".nargo-1.0.0-beta.11" / "bin" / "nargo"))
BATCH = 50
FR = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001
AMOUNT_BITS = 127

GEN_INPUTS = {
    "register": ["sk", "addr_f", "acct_f"],
    "withdraw": ["sk", "v", "r", "a", "r_e", "k_aud_s_scalar", "addr_f", "sigma"],
    "transfer": ["sk", "v", "r", "v_transfer", "r_e", "vk_b", "k_aud_r_scalar", "k_aud_s_scalar", "addr_f", "sigma"],
    "set_spender": ["sk", "v", "r", "v_a", "r_e", "sk_op", "op_i", "k_aud_s_scalar", "addr_f", "sigma", "sigma_a"],
    "spender_transfer": ["sk_op", "dvk_i", "v_a", "v_transfer", "r_e", "sigma_a", "sigma_a_new", "vk_recipient", "k_aud_r_scalar", "k_aud_s_scalar"],
    "clawback": ["k_aud", "v_s", "r_s", "v_r", "r_r", "alpha", "addr_f", "acct_f", "dest_f", "nonce"],
}

FIXTURE_GLOBALS = {
    "register": {"sk": "SK", "addr_f": "ADDR_F", "acct_f": "ACCT_F"},
    "withdraw": {"sk": "SK", "v": "V", "r": "R", "a": "A", "r_e": "R_E", "k_aud_s_scalar": "K_AUD_S_SCALAR", "addr_f": "ADDR_F", "sigma": "SIGMA"},
    "transfer": {"sk": "SK", "v": "V", "r": "R", "v_transfer": "V_TRANSFER", "r_e": "R_E", "vk_b": "VK_B", "k_aud_r_scalar": "K_AUD_R_SCALAR", "k_aud_s_scalar": "K_AUD_S_SCALAR", "addr_f": "ADDR_F", "sigma": "SIGMA"},
    "set_spender": {"sk": "SK", "v": "V", "r": "R", "v_a": "V_A", "r_e": "R_E", "sk_op": "SK_OP", "op_i": "OP_I", "k_aud_s_scalar": "K_AUD_S_SCALAR", "addr_f": "ADDR_F", "sigma": "SIGMA", "sigma_a": "SIGMA_A"},
    "spender_transfer": {"sk_op": "SK_OP", "dvk_i": "DVK_I", "v_a": "V_A", "v_transfer": "V_TRANSFER", "r_e": "R_E", "sigma_a": "SIGMA_A", "sigma_a_new": "SIGMA_A_NEW", "vk_recipient": "VK_RECIPIENT", "k_aud_r_scalar": "K_AUD_R_SCALAR", "k_aud_s_scalar": "K_AUD_S_SCALAR"},
    "clawback": {"k_aud": "K_AUD_SCALAR", "v_s": "V_S", "r_s": "R_S", "v_r": "V_R", "r_r": "R_R", "alpha": "ALPHA", "addr_f": "ADDR_F", "acct_f": "ACCT_F", "dest_f": "DEST_F", "nonce": "NONCE"},
}

_rng = secrets.SystemRandom()


def field():
    return _rng.randrange(1, FR)


def amount():
    choice = _rng.random()
    if choice < 0.05:
        return 0
    if choice < 0.10:
        return 1
    if choice < 0.15:
        return (1 << AMOUNT_BITS) - 1
    return _rng.getrandbits(_rng.randint(1, AMOUNT_BITS))


def part(total):
    choice = _rng.random()
    if choice < 0.1:
        return 0
    if choice < 0.2:
        return total
    return _rng.randint(0, total)


def random_row(circuit):
    if circuit == "register":
        return [field(), field(), field()]
    if circuit == "withdraw":
        v = amount()
        return [field(), v, field(), part(v), field(), field(), field(), field()]
    if circuit == "transfer":
        v = amount()
        return [field(), v, field(), part(v), field(), field(), field(), field(), field(), field()]
    if circuit == "set_spender":
        v = amount()
        return [field(), v, field(), part(v), field(), field(), field(), field(), field(), field(), field()]
    if circuit == "spender_transfer":
        v_a = amount()
        sigma_a = field()
        sigma_a_new = field()
        while sigma_a_new == sigma_a:
            sigma_a_new = field()
        return [field(), field(), v_a, part(v_a), field(), sigma_a, sigma_a_new, field(), field(), field()]
    if circuit == "clawback":
        v_s, v_r = amount(), amount()
        alpha = part(min(v_s + v_r, (1 << AMOUNT_BITS) - 1))
        while v_s + v_r - alpha >= 1 << AMOUNT_BITS:
            alpha = part(min(v_s + v_r, (1 << AMOUNT_BITS) - 1))
        return [field(), v_s, field(), v_r, field(), alpha, field(), field(), field(), field()]
    raise ValueError(circuit)


def circuit_params(circuit):
    return params_of(strip_comments((OZ / circuit / "src" / "main.nr").read_text()), "main")


def write_private(path, text):
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(text)


def run_generator(circuit, rows, tag):
    padded = rows + [rows[0]] * (BATCH - len(rows))
    body = ",".join("[" + ",".join(f'"{hex(v) if isinstance(v, int) else v}"' for v in row) + "]" for row in padded)
    prover = f"Prover_{tag}"
    inputs = GEN / circuit / f"{prover}.toml"
    witness = GEN / "target" / f"gen_{tag}.gz"
    write_private(inputs, f"inputs = [{body}]\n")
    try:
        result = subprocess.run(
            [NARGO, "execute", "--package", f"gen_{circuit}", "--prover-name", prover, f"gen_{tag}"],
            cwd=GEN, capture_output=True, text=True, check=True,
        )
    finally:
        inputs.unlink(missing_ok=True)
        witness.unlink(missing_ok=True)
    output = result.stdout.split("Circuit output:", 1)[1]
    values = re.findall(r"0x[0-9a-fA-F]+|-?\d+", output)
    width = len(circuit_params(circuit))
    rows_out = [values[i * width:(i + 1) * width] for i in range(BATCH)]
    return rows_out[: len(rows)]


def write_witness(circuit, values, tag):
    params = circuit_params(circuit)
    prover = f"Prover_{tag}"
    inputs = OZ / circuit / f"{prover}.toml"
    witness = OZ / "target" / f"w_{tag}.gz"
    write_private(inputs, "".join(f'{p} = "{v}"\n' for p, v in zip(params, values)))
    try:
        subprocess.run(
            [NARGO, "execute", "--package", f"circuit_{circuit}", "--prover-name", prover, f"w_{tag}"],
            cwd=OZ, capture_output=True, text=True, check=True,
        )
    except BaseException:
        witness.unlink(missing_ok=True)
        raise
    finally:
        inputs.unlink(missing_ok=True)
    return witness


def check_against_fixtures():
    for circuit, mapping in FIXTURE_GLOBALS.items():
        source = strip_comments((OZ / circuit / "src" / "tests.nr").read_text())
        constants = dict(re.findall(r"global\s+([A-Z0-9_]+)\s*:\s*Field\s*=\s*([^;]+);", source))
        row = [constants[mapping[name]].strip() for name in GEN_INPUTS[circuit]]
        generated = run_generator(circuit, [row], f"check_{circuit}")[0]
        expected = [value for _, value in fixture_inputs(OZ / circuit)]
        mismatches = [p for p, g, e in zip(circuit_params(circuit), generated, expected) if int(g, 0) != int(e, 0)]
        print(f"{circuit}: {'matches OpenZeppelin fixture' if not mismatches else 'MISMATCH ' + str(mismatches)}")
        if mismatches:
            raise SystemExit(1)


if __name__ == "__main__":
    check_against_fixtures()
