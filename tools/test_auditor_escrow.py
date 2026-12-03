import itertools
import json
import secrets
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auditor_escrow as esc

HOLDERS = ("officer-a", "officer-b", "sealed-backup")


def fake_point(k):
    return f"{(k * 7) % esc.FR:064x}{(k * 11) % esc.FR:064x}"


def shares_for(k, holders=HOLDERS, auditor_id=2):
    return esc.split(k, "testnet", "CAUDITOR", auditor_id, fake_point(k), list(holders))


class EscrowTests(unittest.TestCase):
    def test_any_two_shares_rebuild_the_key(self):
        for _ in range(20):
            k = secrets.randbelow(esc.FR - 1) + 1
            shares = shares_for(k)
            for pair in itertools.permutations(shares, 2):
                self.assertEqual(esc.combine([dict(s) for s in pair], fake_point), k)
            self.assertEqual(esc.combine(shares, fake_point), k)

    def test_one_share_never_rebuilds(self):
        shares = shares_for(5)
        for share in shares:
            with self.assertRaisesRegex(esc.EscrowError, "two or three shares"):
                esc.combine([share], fake_point)

    def test_one_share_is_consistent_with_every_key(self):
        shares = shares_for(secrets.randbelow(esc.FR - 1) + 1)
        for share in shares:
            x, y = share["index"], int(share["share"], 16)
            for _ in range(50):
                candidate = secrets.randbelow(esc.FR - 1) + 1
                slope = (y - candidate) * pow(x, -1, esc.FR) % esc.FR
                self.assertEqual((candidate + slope * x) % esc.FR, y)

    def test_one_share_does_not_depend_on_the_key(self):
        firsts = {shares_for(5)[0]["share"] for _ in range(3)}
        self.assertEqual(len(firsts), 3)

    def test_tampered_share_is_refused(self):
        for victim in range(3):
            for pair in itertools.combinations(range(3), 2):
                if victim not in pair:
                    continue
                s = shares_for(5)
                s[victim]["share"] = hex((int(s[victim]["share"], 16) + 1) % esc.FR)
                with self.assertRaisesRegex(esc.EscrowError, "does not match the registered auditor key"):
                    esc.combine([s[i] for i in pair], fake_point)

    def test_tampered_share_among_three_is_refused(self):
        s = shares_for(5)
        s[2]["share"] = hex((int(s[2]["share"], 16) + 1) % esc.FR)
        with self.assertRaisesRegex(esc.EscrowError, "shares disagree"):
            esc.combine(s, fake_point)

    def test_tampered_index_is_refused(self):
        s = shares_for(5)
        s[0]["index"] = 3
        with self.assertRaisesRegex(esc.EscrowError, "does not match the registered auditor key"):
            esc.combine(s[:2], fake_point)

    def test_the_same_share_twice_is_refused(self):
        s = shares_for(5)
        with self.assertRaisesRegex(esc.EscrowError, "same share index"):
            esc.combine([s[0], dict(s[0])], fake_point)

    def test_relabelled_holder_is_refused(self):
        s = shares_for(5)
        s[1]["holder"] = s[0]["holder"]
        with self.assertRaisesRegex(esc.EscrowError, "same holder"):
            esc.combine(s[:2], fake_point)

    def test_shares_of_different_keys_are_refused(self):
        with self.assertRaisesRegex(esc.EscrowError, "different keys"):
            esc.combine([shares_for(5)[0], shares_for(6)[1]], fake_point)

    def test_relabelled_business_is_refused(self):
        s = shares_for(5)
        for share in s:
            share["auditor_id"] = 3
        with self.assertRaisesRegex(esc.EscrowError, "does not match its key id"):
            esc.combine(s[:2], fake_point)

    def test_old_two_of_two_shares_are_refused(self):
        s = shares_for(5)[:2]
        for share in s:
            del share["scheme"]
        with self.assertRaisesRegex(esc.EscrowError, "unknown scheme"):
            esc.combine(s, fake_point)

    def test_three_distinct_holders_are_required(self):
        for holders in (("officer-a", "officer-b"), ("officer-a", "officer-a", "sealed-backup")):
            with self.assertRaisesRegex(esc.EscrowError, "three distinct holders"):
                shares_for(5, holders=holders)

    def test_holder_names_cannot_escape_the_output_directory(self):
        for bad in ("../officer", "a/b", "", "x" * 65):
            with self.assertRaisesRegex(esc.EscrowError, "holder names"):
                esc.split(5, "testnet", "CAUDITOR", 1, "ab" * 64, [bad, "officer-b", "sealed-backup"])

    def test_the_command_line_never_prints_a_share_or_the_key(self):
        import os
        import stat
        import subprocess
        import tempfile
        k = secrets.randbelow(esc.FR - 1) + 1
        tool = str(Path(esc.__file__))
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp, "key")
            key_file.write_text(hex(k))
            out_dir = Path(tmp, "shares")
            split = subprocess.run(["python3", "-I", tool, "split", "--key-file", str(key_file), "--network", "testnet",
                                    "--auditor", "CAUDITOR", "--auditor-id", "1", "--holders", ",".join(HOLDERS),
                                    "--out-dir", str(out_dir)], capture_output=True, text=True)
            self.assertEqual(split.returncode, 0, split.stderr)
            files = sorted(out_dir.iterdir())
            self.assertEqual(len(files), 3)
            self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o700)
            shares = [json.loads(f.read_text())["share"] for f in files]
            for f in files:
                self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
            out_file = Path(tmp, "rebuilt")
            combine = subprocess.run(["python3", "-I", tool, "combine", "--out", str(out_file), str(files[0]), str(files[2])],
                                     capture_output=True, text=True)
            self.assertEqual(combine.returncode, 0, combine.stderr)
            self.assertEqual(int(out_file.read_text().strip(), 16), k)
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o600)
            again = subprocess.run(["python3", "-I", tool, "combine", "--out", str(out_file), str(files[0]), str(files[1])],
                                   capture_output=True, text=True)
            self.assertNotEqual(again.returncode, 0)
            printed = split.stdout + split.stderr + combine.stdout + combine.stderr + again.stdout + again.stderr
            for secret in [hex(k), hex(k)[2:], *shares, *(s[2:] for s in shares)]:
                self.assertNotIn(secret, printed)

    def test_real_grumpkin_point_round_trip(self):
        k = secrets.randbelow(esc.FR - 1) + 1
        point = esc.public_point(k)
        shares = esc.split(k, "testnet", "CAUDITOR", 2, point, list(HOLDERS))
        for pair in itertools.combinations(shares, 2):
            self.assertEqual(esc.combine(list(pair)), k)


if __name__ == "__main__":
    unittest.main()
