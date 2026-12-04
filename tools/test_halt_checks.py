import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_review_checks as trc
import test_verify_deployment as tvd
import verify_deployment as vd

HALT = {"window": 17280, "min_hold": 1440, "budget": 51840, "halted": False}


def live_status(**changes):
    status = {"halted": False, "recorded": False, "start": 0, "expiry": 0, "initiator_index": None, "timelock_owned": False,
              "config": {"window": 17280, "min_hold": 1440, "budget": 51840}, "used_in_period": 0}
    status.update({k: v for k, v in changes.items() if k != "config"})
    status["config"].update(changes.get("config", {}))
    return status


class HaltChecks(unittest.TestCase):
    def setUp(self):
        self.chain = tvd.FakeChain(vd.WASM_DIR)
        self.chain.exported |= vd.PILOT_EXPORTS | vd.HALT_EXPORTS
        self.chain.views[(tvd.TOKEN, "pilot_policy")] = trc.live_pilot()
        self.chain.views[(tvd.TOKEN, "halt_status")] = live_status()
        self.chain.views[(tvd.ASSET, "decimals")] = 7
        self.manifest = tvd.manifest()
        self.manifest["policy"] = {"cap": True, "pause": True, "allow_list": True}
        self.manifest["pilot"] = {**trc.live_pilot(), "halt": dict(HALT)}

    def findings(self):
        return vd.verify(self.manifest, self.chain, vd.WASM_DIR)[0]

    def test_matching_halt_configuration_passes(self):
        self.assertEqual(self.findings(), [])

    def test_each_halt_setting_that_differs_is_reported(self):
        for field, value in (("window", 17281), ("min_hold", 360), ("budget", 60480)):
            self.chain.views[(tvd.TOKEN, "halt_status")] = live_status(config={field: value})
            self.assertEqual(self.findings(), [f"halt: {field} is {value} ledgers, manifest says {HALT[field]}"])

    def test_a_live_halt_the_manifest_does_not_expect_is_reported(self):
        self.chain.views[(tvd.TOKEN, "halt_status")] = live_status(halted=True, recorded=True, expiry=99)
        self.assertEqual(self.findings(), ["halt: token halted state is True, manifest says False"])
        self.manifest["pilot"]["halt"]["halted"] = True
        self.assertEqual(self.findings(), [])

    def test_manifest_and_token_must_agree_on_having_halt_controls(self):
        del self.manifest["pilot"]["halt"]
        self.assertIn("halt: token has halt controls but the manifest has no pilot.halt section", self.findings())
        self.manifest["pilot"]["halt"] = dict(HALT)
        self.chain.exported -= vd.HALT_EXPORTS
        self.assertIn("halt: required by the manifest but the token has no halt controls", self.findings())
        self.chain.exported |= {"emergency_halt", "halt_status"}
        self.assertTrue(any(f.startswith("halt: token exports only") for f in self.findings()))

    def test_two_or_three_guardians_pass_and_other_counts_fail(self):
        for count, ok in ((2, True), (3, True), (1, False), (4, False)):
            guardians = [trc.G1, trc.G2, trc.G3, "G" + "Z" * 55][:count]
            self.chain.views[(tvd.TOKEN, "pilot_policy")]["guardians"] = guardians
            self.manifest["pilot"]["guardians"] = guardians
            findings = self.findings()
            self.assertEqual(not any("guardian account shape" in f for f in findings), ok, (count, findings))

    def test_a_guardian_that_holds_another_role_is_reported(self):
        self.chain.views[(tvd.TOKEN, "pilot_policy")]["guardians"] = [trc.G1, tvd.EXECUTOR]
        self.manifest["pilot"]["guardians"] = [trc.G1, tvd.EXECUTOR]
        self.assertTrue(any("also holds another privileged role" in f for f in self.findings()))

    def test_each_pilot_field_that_differs_from_the_live_chain_is_reported(self):
        changes = {
            "cap": "1", "paused": True, "admitted": [trc.G1], "frozen": [trc.G2],
            "guardians": [trc.G1, trc.G2],
        }
        for field, value in changes.items():
            live = trc.live_pilot()
            live[field] = value
            self.chain.views[(tvd.TOKEN, "pilot_policy")] = live
            findings = self.findings()
            self.assertIn(f"pilot: {field} differs from the manifest", findings, field)
        live = trc.live_pilot()
        live["business_caps"] = {"1": "5"}
        self.chain.views[(tvd.TOKEN, "pilot_policy")] = live
        self.assertIn("pilot: live policy still publishes per-auditor caps", self.findings())

    def test_guardian_holders_differing_only_by_case_count_as_one(self):
        self.manifest["signers"] += [
            {"key": trc.G1, "account": "guardian", "holder": "Frank", "custody": "hardware key"},
            {"key": trc.G2, "account": "guardian", "holder": "frank ", "custody": "hardware key"},
        ]
        self.assertTrue(any("one holder" in f for f in self.findings()))


if __name__ == "__main__":
    unittest.main()
