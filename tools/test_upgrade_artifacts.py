import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import upgrade_artifacts as ua


class UpgradeArtifactTests(unittest.TestCase):
    def test_every_artifact_is_pinned_to_a_full_sha256(self):
        self.assertEqual(set(ua.ARTIFACTS), {"OBIBA_V1_TOKEN_WASM", "OBIBA_PILOT_TOKEN_WASM", "OBIBA_LEGACY_TOKEN_WASM"})
        for contract, digest in ua.ARTIFACTS.values():
            self.assertEqual(len(contract), 56)
            self.assertEqual(len(digest), 64)

    def test_a_mismatching_build_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "x.wasm")
            path.write_bytes(b"not the pilot")
            with self.assertRaises(ua.ArtifactError):
                ua.check(path, ua.ARTIFACTS["OBIBA_PILOT_TOKEN_WASM"][1])
            ua.check(path, hashlib.sha256(b"not the pilot").hexdigest())

    def test_a_cached_file_with_the_wrong_hash_is_deleted_not_used(self):
        with tempfile.TemporaryDirectory() as d:
            for _, digest in ua.ARTIFACTS.values():
                Path(d, f"{digest[:16]}.wasm").write_bytes(b"tampered")
            with self.assertRaises(ua.ArtifactError):
                ua.fetch(d)
            self.assertEqual(len(list(Path(d).glob("*.wasm"))), len(ua.ARTIFACTS) - 1)


if __name__ == "__main__":
    unittest.main()
