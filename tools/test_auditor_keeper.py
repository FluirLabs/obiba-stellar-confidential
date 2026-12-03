import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auditor_keeper as keeper

AUDITOR = "CAUDITOR"
P0, P1 = "00" * 64, "11" * 64


class FakeStellar:
    network = "fake"

    def __init__(self, latest, live):
        self.latest = latest
        self.live = dict(live)
        self.history = [{"point": P0, "from_ledger": 10}]
        self.restored = []
        self.extended = []

    def latest_ledger(self):
        return self.latest

    def key_xdr(self, scval):
        return json.dumps(scval, sort_keys=True)

    def wasm_hash(self, contract):
        return "HASH"

    def live_until(self, contract, target):
        return self.live.get(target)

    def restore(self, contract, target):
        self.restored.append(target)
        self.live[target] = self.latest + 16

    def extend(self, contract, target, ledgers):
        self.extended.append(target)
        self.live[target] = self.latest + ledgers

    def view(self, contract, function, *args):
        return list(self.history)


def targets(stellar):
    return list(keeper.entries(stellar, AUDITOR, 1).values())


class KeeperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def stellar(self, live_until):
        s = FakeStellar(1000, {})
        for target in targets(s):
            s.live[target] = live_until
        return s

    def test_live_entries_are_extended_not_restored(self):
        s = self.stellar(5000)
        keeper.keep(s, AUDITOR, [1], self.dir, 518400)
        self.assertEqual(s.restored, [])
        self.assertEqual(sorted(map(str, s.extended)), sorted(map(str, targets(s))))
        self.assertTrue(all(s.live[t] == 1000 + 518400 for t in targets(s)))

    def test_archived_entries_are_restored_then_extended(self):
        s = self.stellar(0)
        report = keeper.keep(s, AUDITOR, [1], self.dir, 518400)
        self.assertEqual(len(s.restored), 4)
        self.assertTrue(any(line.startswith("restored History(1)") for line in report))
        self.assertTrue(all(s.live[t] == 1000 + 518400 for t in targets(s)))

    def test_expired_but_not_zero_counts_as_archived(self):
        s = self.stellar(999)
        keeper.keep(s, AUDITOR, [1], self.dir, 518400)
        self.assertEqual(len(s.restored), 4)

    def test_missing_entry_fails(self):
        s = self.stellar(5000)
        s.live[targets(s)[2]] = None
        with self.assertRaisesRegex(keeper.KeeperError, "History\\(1\\) not found"):
            keeper.keep(s, AUDITOR, [1], self.dir, 518400)

    def test_backup_records_every_version_and_appends(self):
        s = self.stellar(5000)
        keeper.keep(s, AUDITOR, [1], self.dir, 518400)
        s.history.append({"point": P1, "from_ledger": 900})
        keeper.keep(s, AUDITOR, [1], self.dir, 518400)
        data = json.loads((self.dir / f"fake-{AUDITOR}-1.json").read_text())
        self.assertEqual([(v["version"], v["point"], v["from_ledger"]) for v in data["versions"]],
                         [(0, P0, 10), (1, P1, 900)])

    def test_rewritten_history_is_refused(self):
        s = self.stellar(5000)
        keeper.keep(s, AUDITOR, [1], self.dir, 518400)
        s.history[0] = {"point": P1, "from_ledger": 10}
        with self.assertRaisesRegex(keeper.KeeperError, "no longer matches"):
            keeper.keep(s, AUDITOR, [1], self.dir, 518400)

    def test_backup_of_another_auditor_is_refused(self):
        s = self.stellar(5000)
        path = self.dir / f"fake-{AUDITOR}-1.json"
        path.write_text(json.dumps({"network": "fake", "contract": "COTHER", "auditor_id": 1, "versions": []}))
        with self.assertRaisesRegex(keeper.KeeperError, "belongs to another auditor"):
            keeper.keep(s, AUDITOR, [1], self.dir, 518400)

    def test_empty_history_fails(self):
        s = self.stellar(5000)
        s.history = []
        with self.assertRaisesRegex(keeper.KeeperError, "empty key history"):
            keeper.keep(s, AUDITOR, [1], self.dir, 518400)


if __name__ == "__main__":
    unittest.main()
