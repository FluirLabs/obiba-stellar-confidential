import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prover_guard
from witness_gen import BATCH, OZ, random_row, run_generator, write_witness

ROOT = Path(__file__).resolve().parent.parent
BB = os.environ["BB"]
STOCK_BB = os.environ["STOCK_BB"]
SRS = os.environ["SRS"]
PROOF_BYTES = 16224


class BbjsProver:
    def __init__(self, bbjs_dir):
        env = dict(os.environ, BBJS_DIR=str(bbjs_dir), SRS=SRS)
        self.process = subprocess.Popen(
            ["node", str(ROOT / "tools" / "bbjs_prover.mjs")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env,
        )

    def call(self, **request):
        self.process.stdin.write(json.dumps(request) + "\n")
        self.process.stdin.flush()
        response = json.loads(self.process.stdout.readline())
        if response["blocked"]:
            raise prover_guard.GuardError(f"bb.js attempted network access: {response['blocked']}")
        if not response["ok"]:
            raise RuntimeError(response["error"])
        return response

    def close(self):
        self.process.stdin.close()
        self.process.wait()


def native(bb, args, check=True):
    return prover_guard.run_bb(bb, SRS, args, check=check)


def native_verify(bb, vk, sample):
    result = native(bb, ["verify", "-s", "ultra_honk", "--oracle_hash", "keccak", "--zk", "-k", str(vk),
                         "-p", str(sample / "proof"), "-i", str(sample / "public_inputs")], check=False)
    return result.returncode == 0


def words_differing(a, b):
    return sum(a[i:i + 32] != b[i:i + 32] for i in range(0, min(len(a), len(b)), 32))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--circuit", required=True)
    parser.add_argument("--n", type=int, default=1000)
    parser.add_argument("--out", required=True)
    parser.add_argument("--bbjs", required=True)
    parser.add_argument("--stock-bbjs", required=True)
    parser.add_argument("--stock-every", type=int, default=100)
    args = parser.parse_args()

    try:
        prover_guard.check_bb(BB)
        prover_guard.check_srs(SRS)
        prover_guard.check_vk_files()
    except prover_guard.GuardError as error:
        print(f"prover check failed: {error}", file=sys.stderr)
        raise SystemExit(1)

    circuit = args.circuit
    bytecode = OZ / "target" / f"circuit_{circuit}.json"
    vk = ROOT / "testdata" / "vks" / f"{circuit}.vk.bin"
    out = Path(args.out) / circuit
    out.mkdir(parents=True, exist_ok=True)
    patched = BbjsProver(args.bbjs)
    stock = BbjsProver(args.stock_bbjs)
    manifest = open(out / "manifest.jsonl", "a")
    results = open(out / "results.jsonl", "a")
    start = time.time()
    done = 0
    while done < args.n:
        rows = [random_row(circuit) for _ in range(min(BATCH, args.n - done))]
        for values in run_generator(circuit, rows, f"bj_{circuit}"):
            sid = f"{done:05d}"
            sample = out / sid
            witness = write_witness(circuit, values, f"bj_{circuit}")
            try:
                native(BB, ["prove", "-s", "ultra_honk", "--oracle_hash", "keccak", "--zk",
                            "-b", str(bytecode), "-w", str(witness), "-o", str(sample / "native")])
                patched.call(cmd="prove", circuit=str(bytecode), witness=str(witness), out=str(sample / "bbjs"))
                use_stock = done % args.stock_every == 0
                if use_stock:
                    stock.call(cmd="prove", circuit=str(bytecode), witness=str(witness), out=str(sample / "stock_bbjs"))
            finally:
                witness.unlink()

            n_proof = (sample / "native" / "proof").read_bytes()
            j_proof = (sample / "bbjs" / "proof").read_bytes()
            row = {
                "id": sid,
                "bbjs_proof_bytes": len(j_proof),
                "same_public_inputs": (sample / "native" / "public_inputs").read_bytes() == (sample / "bbjs" / "public_inputs").read_bytes(),
                "words_differing": words_differing(n_proof, j_proof),
                "native_accepts_native": native_verify(BB, vk, sample / "native"),
                "native_accepts_bbjs": native_verify(BB, vk, sample / "bbjs"),
                "stock_bb_accepts_bbjs": native_verify(STOCK_BB, vk, sample / "bbjs"),
                "bbjs_accepts_bbjs": patched.call(cmd="verify", circuit=str(bytecode), proof=str(sample / "bbjs" / "proof"),
                                                  public_inputs=str(sample / "bbjs" / "public_inputs"))["valid"],
                "bbjs_accepts_native": patched.call(cmd="verify", circuit=str(bytecode), proof=str(sample / "native" / "proof"),
                                                    public_inputs=str(sample / "native" / "public_inputs"))["valid"],
            }
            entries = [("valid", "native", row["native_accepts_native"]), ("valid_bbjs", "bbjs", row["native_accepts_bbjs"])]
            if use_stock:
                row["native_accepts_stock_bbjs"] = native_verify(BB, vk, sample / "stock_bbjs")
                entries.append(("stock_bbjs", "stock_bbjs", row["native_accepts_stock_bbjs"]))
            for kind, folder, verdict in entries:
                manifest.write(json.dumps({"id": f"{sid}/{folder}", "kind": kind, "native": verdict,
                                           "proof": f"{sid}/{folder}/proof", "public_inputs": f"{sid}/{folder}/public_inputs"}) + "\n")
            results.write(json.dumps(row) + "\n")
            manifest.flush()
            results.flush()
            done += 1
            if done % 50 == 0:
                print(f"{circuit}: {done}/{args.n} in {time.time() - start:.0f}s", flush=True)
    patched.close()
    stock.close()
    prover_guard.check_srs(SRS)
    print(f"{circuit}: done {done} in {time.time() - start:.0f}s", flush=True)


if __name__ == "__main__":
    main()
