import copy
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_deployment as vd

ROOT = vd.ROOT
TOKEN, TIMELOCK, AUDITOR, VERIFIER, ASSET = "CTOKEN", "CTIMELOCK", "CAUDITOR", "CVERIFIER", "CASSET"
MANAGER, CANCELLER, EXECUTOR, REGISTRAR = "GMANAGER", "GCANCELLER", "GEXECUTOR", "GREGISTRAR"
M1, M2, M3, C1, C2 = "GM1", "GM2", "GM3", "GC1", "GC2"
POINT = "ab" * 64
TOKEN_FUNCTIONS = {"upgrade", "upgrader", "verifier", "auditor", "underlying_asset", "register", "deposit", "registrar", "allow_registration"}


def account(account_id, signers, thresholds="00020202"):
    return {"account_id": account_id, "thresholds": thresholds, "signers": [{"key": k, "weight": 1} for k in signers]}


KEY_REGISTRAR = "GKEYREGISTRAR"
COMPLIANCE = "GCOMPLIANCEREGISTRAR"


class FakeChain:
    def __init__(self, wasm_dir):
        self.code = {c: hashlib.sha256((wasm_dir / f"{w}.wasm").read_bytes()).hexdigest() for c, w in
                     ((TIMELOCK, "obiba_timelock"), (VERIFIER, "obiba_zk_verifier"), (AUDITOR, "obiba_auditor"), (TOKEN, "obiba_confidential_token"))}
        self.views = {
            (TOKEN, "upgrader"): TIMELOCK, (TOKEN, "verifier"): VERIFIER, (TOKEN, "auditor"): AUDITOR,
            (TOKEN, "underlying_asset"): ASSET, (TOKEN, "registrar"): REGISTRAR, (TIMELOCK, "get_admin"): TIMELOCK, (TIMELOCK, "get_min_delay"): 120960,
            (AUDITOR, "governor"): TIMELOCK, (AUDITOR, "get_key"): POINT,
            (AUDITOR, "ledger"): TOKEN, (AUDITOR, "registrar"): KEY_REGISTRAR, (AUDITOR, "compliance_registrar"): COMPLIANCE,
            (AUDITOR, "key_history"): [{"point": POINT, "from_ledger": 1}],
        }
        self.roles = {"proposer": [MANAGER], "canceller": [CANCELLER], "executor": [EXECUTOR]}
        self.vks = {t: (ROOT / "testdata" / "vks" / f"{c}.vk.bin").read_bytes().hex() for c, t in vd.CIRCUITS.items()}
        self.exported = set(TOKEN_FUNCTIONS)
        self.accounts = {MANAGER: account(MANAGER, [M1, M2, M3]), CANCELLER: account(CANCELLER, [C1, C2], "00010101")}

    def wasm_sha256(self, contract):
        return self.code[contract]

    def view(self, contract, function, *args):
        if function == "get_role_member_count":
            return len(self.roles[args[1]])
        if function == "get_role_member":
            return self.roles[args[1]][int(args[3])]
        if function == "get_verification_key":
            return self.vks[int(args[1])]
        return copy.deepcopy(self.views[(contract, function)])

    def functions(self, contract):
        return set(self.exported)

    def account(self, address):
        if address not in self.accounts:
            raise RuntimeError(f"account {address} not found")
        return copy.deepcopy(self.accounts[address])


def manifest():
    return {
        "network": "fake",
        "contracts": {"timelock": TIMELOCK, "verifier": VERIFIER, "auditor": AUDITOR, "token": TOKEN},
        "config": {"manager": MANAGER, "canceller": CANCELLER, "executor": EXECUTOR, "registrar": REGISTRAR, "min_delay": 120960,
                   "underlying_asset": ASSET, "auditor_id": 1, "auditor_point": POINT},
        "policy": {"cap": False, "pause": False, "allow_list": False},
        "signers": [
            {"key": M1, "account": "manager", "holder": "alice", "custody": "hardware key"},
            {"key": M2, "account": "manager", "holder": "bob", "custody": "hardware key"},
            {"key": M3, "account": "manager", "holder": "carol", "custody": "hardware key"},
            {"key": C1, "account": "canceller", "holder": "dave", "custody": "hardware key"},
            {"key": C2, "account": "canceller", "holder": "erin", "custody": "hardware key"},
        ],
    }


class VerifyDeploymentTests(unittest.TestCase):
    def setUp(self):
        self.chain = FakeChain(vd.WASM_DIR)
        self.manifest = manifest()

    def findings(self):
        return vd.verify(self.manifest, self.chain, vd.WASM_DIR)

    def assert_finding(self, text):
        findings, _ = self.findings()
        self.assertTrue(any(text in f for f in findings), findings)

    def test_correct_deployment_passes_and_reports_policies_not_built(self):
        findings, notes = self.findings()
        self.assertEqual(findings, [])
        self.assertIn("policy: cap not built", notes)
        self.assertIn("policy: pause not built", notes)
        self.assertIn("policy: allow_list not built", notes)

    def test_compliance_registry_configuration_is_required(self):
        for view, value, message in [
            ("ledger", None, "auditor: ledger is not the token"),
            ("ledger", "CSOMETHINGELSE", "auditor: ledger is not the token"),
            ("registrar", None, "auditor: key registrar is not set"),
            ("compliance_registrar", None, "auditor: compliance registrar is not set"),
            ("compliance_registrar", KEY_REGISTRAR, "auditor: compliance registrar shares an address with another role"),
            ("compliance_registrar", TIMELOCK, "auditor: compliance registrar shares an address with another role"),
            ("compliance_registrar", REGISTRAR, "auditor: compliance registrar shares an address with another role"),
        ]:
            original = self.chain.views[(AUDITOR, view)]
            self.chain.views[(AUDITOR, view)] = value
            self.assert_finding(message)
            self.chain.views[(AUDITOR, view)] = original
        self.assertEqual(self.findings()[0], [])

    def test_canceller_must_be_its_own_role_holder(self):
        self.chain.roles["canceller"] = [MANAGER]
        self.assert_finding("timelock: canceller members are")

    def test_canceller_cannot_be_the_manager_account(self):
        self.manifest["config"]["canceller"] = MANAGER
        self.chain.roles["canceller"] = [MANAGER]
        self.assert_finding("canceller: must be a separate account")

    def test_canceller_cannot_share_a_key_with_the_manager(self):
        self.chain.accounts[CANCELLER] = account(CANCELLER, [C1, M2], "00010101")
        self.assert_finding("canceller: shares signing keys with the manager")

    def test_canceller_master_key_counts_as_a_key(self):
        self.chain.accounts[CANCELLER] = account(CANCELLER, [], "01010101")
        self.manifest["signers"] = [s for s in self.manifest["signers"] if s["account"] != "canceller"]
        self.assert_finding(f"signers: canceller key {CANCELLER} is active on-chain but missing")

    def test_manager_single_key_is_refused(self):
        self.chain.accounts[MANAGER] = account(MANAGER, [M1], "00010101")
        self.assert_finding("manager: a single key of weight 1 meets the medium threshold 1")

    def test_missing_signer_registry_is_a_mismatch(self):
        del self.manifest["signers"]
        self.assert_finding("signers: manifest has no signer registry")

    def test_unlisted_on_chain_signer_is_a_mismatch(self):
        self.chain.accounts[MANAGER] = account(MANAGER, [M1, M2, M3, "GEXTRA"])
        self.assert_finding("signers: manager key GEXTRA is active on-chain but missing from the registry")

    def test_listed_signer_absent_on_chain_is_a_mismatch(self):
        self.chain.accounts[MANAGER] = account(MANAGER, [M1, M2])
        self.assert_finding("signers: manager key GM3 is in the registry but not active on-chain")

    def test_one_holder_with_two_manager_keys_is_refused(self):
        self.manifest["signers"][1]["holder"] = "alice"
        self.assert_finding("signers: alice holds 2 manager keys")

    def test_holder_on_both_sides_is_refused(self):
        self.manifest["signers"][3]["holder"] = "alice"
        self.assert_finding("signers: alice holds both manager and canceller keys")

    def test_signer_without_custody_is_refused(self):
        self.manifest["signers"][0]["custody"] = ""
        self.assert_finding("signers: GM1 has no holder or custody recorded")

    def test_policy_required_but_not_built_is_a_mismatch(self):
        self.manifest["policy"]["pause"] = True
        self.assert_finding("policy: pause is required by the manifest but the token does not implement it")

    def test_policy_built_but_undeclared_is_a_mismatch(self):
        self.chain.exported |= {"freeze", "is_authorized"}
        self.assert_finding("policy: token exports ['freeze', 'is_authorized'] but the manifest does not declare allow_list")

    def test_registrar_must_match_the_manifest(self):
        self.chain.views[(TOKEN, "registrar")] = "GSOMEONE"
        self.assert_finding("token: registrar is GSOMEONE")

    def test_registrar_cannot_be_the_manager(self):
        self.manifest["config"]["registrar"] = MANAGER
        self.chain.views[(TOKEN, "registrar")] = MANAGER
        self.assert_finding("registrar: must be a separate account")

    def test_declared_and_built_policy_passes(self):
        self.chain.exported |= {"freeze", "is_authorized"}
        self.manifest["policy"]["allow_list"] = True
        findings, notes = self.findings()
        self.assertEqual(findings, [])
        self.assertIn("policy: allow_list enabled", notes)


if __name__ == "__main__":
    unittest.main()
