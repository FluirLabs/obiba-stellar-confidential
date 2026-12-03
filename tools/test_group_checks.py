import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_halt_checks as thc
import test_review_checks as trc
import test_verify_deployment as tvd
import verify_deployment as vd

OWNER = "GOWNER"
BUSINESS = "CBUSINESS"
KEYS = ["aa" * 32, "bb" * 32]


class GroupChain(tvd.FakeChain):
    def __init__(self, wasm_dir):
        super().__init__(wasm_dir)
        self.records = {"1": {"owner": OWNER, "net": "700", "gross_deposits": "900", "gross_outflow": "200"}}
        self.code[BUSINESS] = hashlib.sha256((wasm_dir / "obiba_business_account.wasm").read_bytes()).hexdigest()
        self.views[(BUSINESS, "policy")] = {"signers": list(KEYS), "threshold": 2, "token": tvd.TOKEN}
        self.views[(BUSINESS, "policy_version")] = 1

    def view(self, contract, function, *args):
        if function == "group_record":
            group_id = args[1]
            if group_id not in self.records:
                raise RuntimeError("UnknownGroup")
            return dict(self.records[group_id])
        return super().view(contract, function, *args)


class GroupChecks(unittest.TestCase):
    def setUp(self):
        self.chain = GroupChain(vd.WASM_DIR)
        self.chain.exported |= vd.PILOT_EXPORTS | vd.HALT_EXPORTS | vd.GROUP_EXPORTS
        self.chain.views[(tvd.TOKEN, "pilot_policy")] = trc.live_pilot()
        self.chain.views[(tvd.TOKEN, "halt_status")] = thc.live_status()
        self.chain.views[(tvd.TOKEN, "pool_accounting")] = {"reserve": "750", "credited": "700", "surplus": "50", "ready": True}
        self.chain.views[(tvd.TOKEN, "outflow_limits")] = {"pool_daily": "700000000000", "group_daily": "350000000000"}
        self.chain.views[(tvd.ASSET, "decimals")] = 7
        self.manifest = tvd.manifest()
        self.manifest["policy"] = {"cap": True, "pause": True, "allow_list": True}
        self.manifest["pilot"] = {**trc.live_pilot(), "halt": dict(thc.HALT)}
        self.manifest["groups"] = {"ready": True, "complete": True,
                                   "outflow": {"pool_daily": 700_000_000_000, "group_daily": 350_000_000_000},
                                   "groups": {"1": {"owner": OWNER}}}
        self.manifest["business_accounts"] = [{"address": BUSINESS, "signers": list(KEYS), "threshold": 2, "policy_version": 1}]

    def findings(self):
        return vd.verify(self.manifest, self.chain, vd.WASM_DIR)[0]

    def expect(self, text):
        found = self.findings()
        self.assertTrue(any(text in f for f in found), found)

    def test_matching_groups_limits_and_business_accounts_pass(self):
        self.assertEqual(self.findings(), [])

    def test_migration_marker_must_match(self):
        self.chain.views[(tvd.TOKEN, "pool_accounting")]["ready"] = False
        self.expect("migration state is ready=False")

    def test_a_reserve_deficit_fails(self):
        self.chain.views[(tvd.TOKEN, "pool_accounting")].update({"reserve": "650", "surplus": "-50"})
        self.expect("reserve does not cover credited group backing")

    def test_each_outflow_limit_is_compared_and_unset_is_reported(self):
        self.chain.views[(tvd.TOKEN, "outflow_limits")]["group_daily"] = "1"
        self.expect("group_daily outflow limit differs")
        self.chain.views[(tvd.TOKEN, "outflow_limits")]["pool_daily"] = None
        self.expect("pool_daily outflow limit is unset")

    def test_declared_groups_must_exist_with_their_owner_and_cover_credited_backing(self):
        self.manifest["groups"]["groups"]["2"] = {"owner": OWNER}
        self.expect("group 2 is missing")
        del self.manifest["groups"]["groups"]["2"]
        self.chain.records["1"]["owner"] = "GOTHER"
        self.expect("group 1 owner differs")
        self.chain.records["1"].update({"owner": OWNER, "net": "600"})
        self.expect("declared groups do not account for all credited backing")

    def test_group_section_and_exports_must_agree(self):
        del self.manifest["groups"]
        self.expect("manifest has no groups section")
        self.manifest["groups"] = {"ready": True}
        self.chain.exported -= vd.GROUP_EXPORTS
        self.expect("token has no group accounting")

    def test_business_account_code_token_signers_threshold_and_version_are_checked(self):
        cases = [
            (lambda: self.chain.code.__setitem__(BUSINESS, "00" * 32), "on-chain wasm differs"),
            (lambda: self.chain.views[(BUSINESS, "policy")].__setitem__("token", "COTHER"), "bound to a different token"),
            (lambda: self.chain.views[(BUSINESS, "policy")].__setitem__("signers", ["cc" * 32, "bb" * 32]), "signers differ"),
            (lambda: self.chain.views[(BUSINESS, "policy")].__setitem__("threshold", 1), "threshold differs"),
            (lambda: self.chain.views[(BUSINESS, "policy")].__setitem__("threshold", 3), "signer policy is invalid"),
            (lambda: self.chain.views.__setitem__((BUSINESS, "policy_version"), 2), "policy version differs"),
        ]
        for change, text in cases:
            self.setUp()
            change()
            self.expect(text)

    def test_an_undeclared_business_account_policy_is_reported(self):
        self.manifest["business_accounts"] = [{"address": BUSINESS}]
        self.expect("does not declare its signers and threshold")


if __name__ == "__main__":
    unittest.main()
