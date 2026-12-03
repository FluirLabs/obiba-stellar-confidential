import argparse
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prover_guard
from witness_gen import BATCH, FR, GEN_INPUTS, OZ, random_row, run_generator, write_witness, _rng

ROOT = Path(__file__).resolve().parent.parent
BB = os.environ["BB"]
SRS = os.environ["SRS"]
FP = 0x30644E72E131A029B85045B68181585D97816A916871CA8D3C208C16D87CFD47
PROOF_BYTES = 16224
NON_ZK_PROOF_BYTES = 14592

LAYOUT = (
    [("fr", 16)] + [("g1", 8)] + [("g1", 1)] + [("fr", 1)] + [("fr", 28 * 9)] + [("fr", 40)]
    + [("fr", 1)] + [("g1", 3)] + [("fr", 1)] + [("g1", 27)] + [("fr", 28)] + [("fr", 4)] + [("g1", 2)]
)


def word_kinds():
    kinds = []
    for kind, count in LAYOUT:
        if kind == "fr":
            kinds += [("fr", None)] * count
        else:
            for _ in range(count):
                start = len(kinds)
                kinds += [("g1", start)] * 4
    assert len(kinds) * 32 == PROOF_BYTES
    return kinds


WORDS = word_kinds()
FR_WORDS = [i for i, (k, _) in enumerate(WORDS) if k == "fr"]
G1_STARTS = sorted({s for k, s in WORDS if k == "g1"})


def word(data, i):
    return int.from_bytes(data[32 * i:32 * i + 32], "big")


def put(data, i, value):
    data[32 * i:32 * i + 32] = value.to_bytes(32, "big")


def mutate(proof, public_inputs, kind):
    p, pi = bytearray(proof), bytearray(public_inputs)
    if kind == "bitflip":
        p[_rng.randrange(len(p))] ^= 1 << _rng.randrange(8)
    elif kind == "truncate":
        p = p[: _rng.randrange(0, len(p))]
    elif kind == "truncate_to_non_zk_length":
        p = p[:NON_ZK_PROOF_BYTES]
    elif kind == "pad_zero":
        p += bytes(32 * _rng.randint(1, 4))
    elif kind == "pad_random":
        p += _rng.randbytes(_rng.randint(1, 64))
    elif kind == "fr_plus_modulus":
        candidates = [i for i in FR_WORDS if word(p, i) + FR < 1 << 256]
        i = _rng.choice(candidates)
        put(p, i, word(p, i) + FR)
    elif kind == "fr_at_or_above_modulus":
        put(p, _rng.choice(FR_WORDS), FR + _rng.randrange(0, 4))
    elif kind == "g1_noncanonical_limbs":
        candidates = [s for s in G1_STARTS for c in (0, 2) if word(p, s + c + 1) > 0]
        s = _rng.choice(candidates)
        c = _rng.choice([c for c in (0, 2) if word(p, s + c + 1) > 0])
        put(p, s + c, word(p, s + c) + (1 << 136))
        put(p, s + c + 1, word(p, s + c + 1) - 1)
    elif kind == "g1_coordinate_plus_p":
        s = _rng.choice(G1_STARTS)
        c = _rng.choice((0, 2))
        value = word(p, s + c) + (word(p, s + c + 1) << 136) + FP
        put(p, s + c, value & ((1 << 136) - 1))
        put(p, s + c + 1, value >> 136)
    elif kind == "public_input_plus_modulus":
        i = _rng.randrange(len(pi) // 32)
        if word(pi, i) + FR < 1 << 256:
            put(pi, i, word(pi, i) + FR)
        else:
            put(pi, i, FR)
    elif kind == "public_input_bitflip":
        pi[_rng.randrange(len(pi))] ^= 1 << _rng.randrange(8)
    elif kind == "swap_words":
        i, j = _rng.sample(range(len(p) // 32), 2)
        a, b = p[32 * i:32 * i + 32], p[32 * j:32 * j + 32]
        p[32 * i:32 * i + 32], p[32 * j:32 * j + 32] = b, a
    elif kind == "random_canonical_fr_word":
        put(p, _rng.choice(FR_WORDS), _rng.randrange(FR))
    else:
        raise ValueError(kind)
    return bytes(p), bytes(pi)


KINDS = [
    "bitflip", "truncate", "truncate_to_non_zk_length", "pad_zero", "pad_random", "fr_plus_modulus",
    "fr_at_or_above_modulus", "g1_noncanonical_limbs", "g1_coordinate_plus_p", "public_input_plus_modulus",
    "public_input_bitflip", "swap_words", "random_canonical_fr_word",
]


def native_verify(vk, proof_path, pi_path):
    result = prover_guard.run_bb(
        BB, SRS, ["verify", "-s", "ultra_honk", "--oracle_hash", "keccak", "--zk",
                  "-k", str(vk), "-p", str(proof_path), "-i", str(pi_path)],
        check=False,
    )
    return result.returncode == 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--circuit", required=True)
    parser.add_argument("--n", type=int, default=1000)
    parser.add_argument("--mutations", type=int, default=8)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    try:
        prover_guard.check_bb(BB)
        prover_guard.check_srs(SRS)
        prover_guard.check_vk_files()
    except prover_guard.GuardError as error:
        print(f"prover check failed: {error}", file=sys.stderr)
        raise SystemExit(1)

    circuit = args.circuit
    out = Path(args.out) / circuit
    out.mkdir(parents=True, exist_ok=True)
    vk = ROOT / "testdata" / "vks" / f"{circuit}.vk.bin"
    manifest = open(out / "manifest.jsonl", "a")
    start = time.time()
    done = 0
    while done < args.n:
        rows = [random_row(circuit) for _ in range(min(BATCH, args.n - done))]
        batch = run_generator(circuit, rows, f"fz_{circuit}")
        for values in batch:
            sample = out / f"{done:05d}"
            sample.mkdir(exist_ok=True)
            witness = write_witness(circuit, values, f"fz_{circuit}")
            prover_guard.run_bb(
                BB, SRS, ["prove", "-s", "ultra_honk", "--oracle_hash", "keccak", "--zk",
                          "-b", str(OZ / "target" / f"circuit_{circuit}.json"), "-w", str(witness), "-o", str(sample)],
            )
            witness.unlink()
            proof = (sample / "proof").read_bytes()
            pi = (sample / "public_inputs").read_bytes()
            entry = {"id": f"{done:05d}", "kind": "valid", "native": native_verify(vk, sample / "proof", sample / "public_inputs"),
                     "proof": f"{done:05d}/proof", "public_inputs": f"{done:05d}/public_inputs"}
            manifest.write(json.dumps(entry) + "\n")
            kinds = _rng.sample(KINDS, args.mutations)
            for m, kind in enumerate(kinds):
                mp, mpi = mutate(proof, pi, kind)
                (sample / f"m{m}.proof").write_bytes(mp)
                (sample / f"m{m}.public_inputs").write_bytes(mpi)
                entry = {"id": f"{done:05d}/m{m}", "kind": kind,
                         "native": native_verify(vk, sample / f"m{m}.proof", sample / f"m{m}.public_inputs"),
                         "proof": f"{done:05d}/m{m}.proof", "public_inputs": f"{done:05d}/m{m}.public_inputs"}
                manifest.write(json.dumps(entry) + "\n")
            manifest.flush()
            done += 1
            if done % 100 == 0:
                print(f"{circuit}: {done}/{args.n} in {time.time() - start:.0f}s", flush=True)
    print(f"{circuit}: done {done} in {time.time() - start:.0f}s", flush=True)


if __name__ == "__main__":
    main()
