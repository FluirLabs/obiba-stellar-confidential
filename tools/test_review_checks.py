import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auditor_escrow as esc
import test_auditor_escrow as tae
import test_verify_deployment as tvd
import verify_deployment as vd

G1 = "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR"
G2 = "GCATS5YOVB6ROX2WUNKGNQ2MP3GMXDMKSG2O4N5CLX3A6W4PZGZZI55U"
G3 = "GDWUSKGGFDI4FRXK5EBTRECZSVQSSWJHHJOGH6JWG3AUMFFMQ435DIAG"


def live_pilot():
    return {"cap": "50000000000", "paused": False, "admitted": [], "frozen": [],
            "guardians": [G1, G2, G3]}


class PilotChecks(unittest.TestCase):
    def setUp(self):
        self.chain = tvd.FakeChain(vd.WASM_DIR)
        self.chain.exported |= vd.PILOT_EXPORTS
        self.chain.views[(tvd.TOKEN, "pilot_policy")] = live_pilot()
        self.chain.views[(tvd.ASSET, "decimals")] = 7
        self.manifest = tvd.manifest()
        self.manifest["policy"] = {"cap": True, "pause": True, "allow_list": True}
        self.manifest["pilot"] = live_pilot()

    def findings(self):
        return vd.verify(self.manifest, self.chain, vd.WASM_DIR)[0]

    def test_review_matching_pilot_state_passes(self):
        self.assertEqual(self.findings(), [])

    def test_review_live_pause_differs_from_manifest(self):
        self.chain.views[(tvd.TOKEN, "pilot_policy")]["paused"] = True
        self.assertIn("pilot: paused differs from the manifest", self.findings())

    def test_review_raised_cap_differs_from_manifest(self):
        self.chain.views[(tvd.TOKEN, "pilot_policy")]["cap"] = str(vd.CAP_MAX)
        self.assertIn("pilot: cap differs from the manifest", self.findings())

    def test_review_guardian_that_is_a_manager_signing_key_is_flagged(self):
        self.chain.accounts[tvd.MANAGER] = tvd.account(tvd.MANAGER, [G1, tvd.M2, tvd.M3])
        self.manifest["signers"][0]["key"] = G1
        self.assertTrue(any("guardian" in f for f in self.findings()), self.findings())

    def test_review_one_holder_with_two_guardian_keys_is_flagged(self):
        self.manifest["signers"] += [
            {"key": G1, "account": "guardian", "holder": "frank", "custody": "hardware key"},
            {"key": G2, "account": "guardian", "holder": "frank", "custody": "hardware key"},
            {"key": G3, "account": "guardian", "holder": "grace", "custody": "hardware key"},
        ]
        self.assertTrue(any("guardian" in f for f in self.findings()), self.findings())

    def test_per_auditor_amount_exports_and_caps_are_reported(self):
        self.chain.exported |= {"business_deposits"}
        self.chain.views[(tvd.TOKEN, "pilot_policy")] = {**live_pilot(), "business_caps": {"1": "10"}}
        findings = self.findings()
        self.assertTrue(any("per-auditor amount views" in f for f in findings), findings)
        self.assertTrue(any("per-auditor caps" in f for f in findings), findings)

    def test_review_business_accounts_in_the_manifest_are_checked(self):
        self.manifest["contracts"]["business_accounts"] = ["CBUSINESS"]
        self.assertTrue(any("business" in f for f in self.findings()), self.findings())


class EscrowChecks(unittest.TestCase):
    def test_review_shares_from_two_splits_of_one_key_are_refused(self):
        a, b = tae.shares_for(5), tae.shares_for(5)
        with self.assertRaisesRegex(esc.EscrowError, "does not match the registered auditor key"):
            esc.combine([a[0], b[1]], tae.fake_point)

    def test_review_holder_labels_are_not_authenticated(self):
        shares = tae.shares_for(5)
        relabelled = [dict(shares[0], holder="mallory"), dict(shares[1], holder="mallory-2")]
        self.assertEqual(esc.combine(relabelled, tae.fake_point), 5)

    def test_review_holders_differing_only_by_case_count_as_distinct(self):
        shares = tae.shares_for(5, holders=("alice", "Alice", "sealed-backup"))
        self.assertEqual(esc.combine(shares, tae.fake_point), 5)


if __name__ == "__main__":
    unittest.main()
