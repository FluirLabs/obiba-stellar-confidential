import os
import stat
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prove_op
import witness_gen as wg


def leftovers():
    found = set()
    for root in (wg.GEN, wg.OZ):
        for pattern in ("*/Prover_*.toml", "target/gen_*.gz", "target/w_*.gz"):
            found |= {(str(p), p.stat().st_mtime_ns) for p in root.glob(pattern)}
    return found


class WitnessHygiene(unittest.TestCase):
    def setUp(self):
        self.before = leftovers()

    def test_key_derivation_leaves_no_input_or_witness_file(self):
        prove_op.keys(hex(wg.field()), "0x1", "0x1")
        self.assertEqual(leftovers() - self.before, set())

    def test_a_full_proof_leaves_no_input_or_witness_file(self):
        prove_op.prove("register", [hex(wg.field()), hex(wg.field()), hex(wg.field())])
        self.assertEqual(leftovers() - self.before, set())

    def test_a_failing_run_still_removes_its_files(self):
        with self.assertRaises(subprocess.CalledProcessError):
            wg.run_generator("keys", [["0xzz", "0x1", "0x1"]], "hygiene_fail")
        self.assertEqual(leftovers() - self.before, set())

    def test_inputs_are_written_readable_only_by_the_owner(self):
        seen = []
        old = set(wg.GEN.glob("keys/Prover_*.toml"))
        real = subprocess.run

        def spy(cmd, **kwargs):
            for path in set(wg.GEN.glob("keys/Prover_*.toml")) - old:
                seen.append(stat.S_IMODE(os.stat(path).st_mode))
            return real(cmd, **kwargs)

        with mock.patch.object(wg.subprocess, "run", spy):
            prove_op.keys(hex(wg.field()), "0x1", "0x1")
        self.assertEqual(seen, [0o600])


if __name__ == "__main__":
    unittest.main()
