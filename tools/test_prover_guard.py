import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prover_guard
from prover_guard import GuardError

ROOT = prover_guard.ROOT
BB = os.environ["BB"]
SRS = os.environ["SRS"]
CIRCUITS = ROOT / "circuits" / "oz" / "target"


def copy_srs(target):
    target.mkdir()
    for name in ("bn254_g1.dat", "bn254_g2.dat"):
        shutil.copy(Path(SRS) / name, target / name)
    return target


class SrsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_pinned_srs_passes(self):
        prover_guard.check_srs(SRS)

    def test_flipped_byte_fails(self):
        srs = copy_srs(self.tmp / "srs")
        data = bytearray((srs / "bn254_g1.dat").read_bytes())
        data[1000] ^= 1
        (srs / "bn254_g1.dat").write_bytes(data)
        with self.assertRaisesRegex(GuardError, "does not match srs.sha256"):
            prover_guard.check_srs(srs)

    def test_truncated_g1_fails_before_bb_runs(self):
        srs = copy_srs(self.tmp / "srs")
        data = (srs / "bn254_g1.dat").read_bytes()
        (srs / "bn254_g1.dat").write_bytes(data[: 64 * 1024])
        with self.assertRaisesRegex(GuardError, "does not match srs.sha256"):
            prover_guard.run_bb(BB, srs, ["--version"])

    def test_missing_g2_fails(self):
        srs = copy_srs(self.tmp / "srs")
        (srs / "bn254_g2.dat").unlink()
        with self.assertRaisesRegex(GuardError, "SRS file missing"):
            prover_guard.check_srs(srs)

    def test_extra_file_fails(self):
        srs = copy_srs(self.tmp / "srs")
        (srs / "grumpkin_g1.dat").write_bytes(b"\0" * 64)
        with self.assertRaisesRegex(GuardError, "unexpected files"):
            prover_guard.check_srs(srs)

    def test_attempted_download_is_blocked_and_reported(self):
        srs = copy_srs(self.tmp / "srs")
        data = (srs / "bn254_g1.dat").read_bytes()
        (srs / "bn254_g1.dat").write_bytes(data[: 64 * 16])
        out = self.tmp / "vk"
        with self.assertRaisesRegex(GuardError, "attempted to download the SRS"):
            prover_guard.run_bb(
                BB, srs,
                ["write_vk", "-s", "ultra_honk", "--oracle_hash", "keccak",
                 "-b", str(CIRCUITS / "circuit_register.json"), "-o", str(out)],
                check_srs_first=False,
            )
        self.assertEqual(len((srs / "bn254_g1.dat").read_bytes()), 64 * 16)


class BinaryTests(unittest.TestCase):
    def test_development_bb_is_refused_in_production(self):
        with mock.patch.dict(os.environ, {"OBIBA_PROVER_MODE": "production"}):
            with self.assertRaisesRegex(GuardError, "not the Docker-built production prover"):
                prover_guard.check_bb(BB)

    def test_production_is_the_default_mode(self):
        env = {k: v for k, v in os.environ.items() if k != "OBIBA_PROVER_MODE"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(prover_guard.mode(), "production")
            with self.assertRaises(GuardError):
                prover_guard.check_bb(BB)

    def test_development_bb_is_accepted_in_development(self):
        with mock.patch.dict(os.environ, {"OBIBA_PROVER_MODE": "development"}):
            prover_guard.check_bb(BB)

    def test_unknown_binary_is_refused_in_any_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "bb"
            fake.write_text("#!/bin/sh\necho 0.87.0-libra-boundary\n")
            fake.chmod(0o755)
            for value in ("production", "development"):
                with mock.patch.dict(os.environ, {"OBIBA_PROVER_MODE": value}):
                    with self.assertRaises(GuardError):
                        prover_guard.check_bb(fake)

    def test_unknown_mode_is_refused(self):
        with mock.patch.dict(os.environ, {"OBIBA_PROVER_MODE": "lenient"}):
            with self.assertRaises(GuardError):
                prover_guard.mode()


class VerificationKeyTests(unittest.TestCase):
    def test_pinned_keys_pass(self):
        prover_guard.check_vk_files()

    def test_bb_writes_the_pinned_keys(self):
        prover_guard.check_vks_from_bb(BB, SRS, CIRCUITS)

    def test_tampered_key_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(ROOT / "testdata" / "vks", root / "testdata" / "vks")
            shutil.copy(ROOT / "testdata.sha256", root / "testdata.sha256")
            data = bytearray((root / "testdata" / "vks" / "transfer.vk.bin").read_bytes())
            data[100] ^= 1
            (root / "testdata" / "vks" / "transfer.vk.bin").write_bytes(data)
            with mock.patch.object(prover_guard, "ROOT", root):
                with self.assertRaisesRegex(GuardError, "transfer.vk.bin"):
                    prover_guard.check_vk_files()


class ProverEntryPointTests(unittest.TestCase):
    def run_tool(self, script, args, srs):
        env = dict(os.environ, SRS=str(srs), OBIBA_PROVER_MODE="development")
        return subprocess.run([sys.executable, "-I", str(ROOT / "tools" / script), *args],
                              capture_output=True, text=True, env=env)

    def test_prove_op_refuses_a_tampered_srs(self):
        with tempfile.TemporaryDirectory() as tmp:
            srs = copy_srs(Path(tmp) / "srs")
            data = bytearray((srs / "bn254_g2.dat").read_bytes())
            data[5] ^= 1
            (srs / "bn254_g2.dat").write_bytes(data)
            result = self.run_tool("prove_op.py", ["register", "0x1", "0x2", "0x3"], srs)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not match srs.sha256", result.stderr)

    def test_fuzz_refuses_a_tampered_srs(self):
        with tempfile.TemporaryDirectory() as tmp:
            srs = copy_srs(Path(tmp) / "srs")
            data = bytearray((srs / "bn254_g1.dat").read_bytes())
            data[64] ^= 1
            (srs / "bn254_g1.dat").write_bytes(data)
            result = self.run_tool("fuzz.py", ["--circuit", "register", "--n", "1", "--out", tmp], srs)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not match srs.sha256", result.stderr)

    def test_prove_op_refuses_a_development_bb_in_production(self):
        env = dict(os.environ, OBIBA_PROVER_MODE="production")
        result = subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "prove_op.py"), "register", "0x1", "0x2", "0x3"],
                                capture_output=True, text=True, env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not the Docker-built production prover", result.stderr)

    def test_prove_op_proves_with_the_pinned_srs(self):
        result = self.run_tool("prove_op.py", ["register", "fresh", "0x2", "0x3"], SRS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(bytes.fromhex(json.loads(result.stdout)["proof"])), 16224)
        prover_guard.check_srs(SRS)


if __name__ == "__main__":
    unittest.main()
