import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WASM_DIR = ROOT / "target" / "wasm32v1-none" / "release"
MIN_DELAY_FLOOR = 120_960
CIRCUITS = {"register": 0, "withdraw": 1, "transfer": 2, "spender_transfer": 3, "set_spender": 4, "clawback": 100}
POLICY_FUNCTIONS = {
    "cap": {"cap", "set_cap", "raise_pool_cap", "lower_pool_cap", "supply_cap", "total_supply_cap"},
    "pause": {"pause", "unpause", "paused", "is_paused"},
    "allow_list": {"is_authorized", "set_admitted", "set_compliance_config", "compliance_config", "freeze", "unfreeze", "is_frozen"},
}
CONTRACTS = {
    "timelock": "obiba_timelock",
    "verifier": "obiba_zk_verifier",
    "auditor": "obiba_auditor",
    "token": "obiba_confidential_token",
}


class Chain:
    def __init__(self, network, source):
        self.network = network
        self.source = source

    def cli(self, *args):
        args = list(args)
        split = args.index("--") if "--" in args else len(args)
        command = ["stellar", *args[:split], "--network", self.network, *args[split:]]
        for attempt in range(6):
            result = subprocess.run(command, capture_output=True, text=True)
            if result.returncode == 0:
                return result.stdout.strip()
            error = result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "stellar failed"
            if "not found" not in error.lower() or attempt == 5:
                raise RuntimeError(error)
            time.sleep(3)

    def view(self, contract, function, *args):
        out = self.cli("contract", "invoke", "--id", contract, "--source-account", self.source, "--send=no",
                       "--", function, *args)
        return json.loads(out) if out else None

    def wasm_sha256(self, contract):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "code.wasm"
            self.cli("contract", "fetch", "--id", contract, "--out-file", str(path))
            return hashlib.sha256(path.read_bytes()).hexdigest()

    def functions(self, contract):
        spec = json.loads(self.cli("contract", "info", "interface", "--id", contract, "--output", "json"))
        return {entry["function_v0"]["name"] for entry in spec if "function_v0" in entry}

    def account(self, address):
        data = json.loads(self.cli("ledger", "entry", "fetch", "account", "--account", address, "--output", "json"))
        entries = data.get("entries") or []
        if not entries:
            raise RuntimeError(f"account {address} not found")
        return entries[0]["val"]["account"]


def role_members(chain, timelock, role):
    count = chain.view(timelock, "get_role_member_count", "--role", role)
    return sorted(chain.view(timelock, "get_role_member", "--role", role, "--index", str(i)) for i in range(count))


def active_keys(account):
    thresholds = account.get("thresholds")
    master = bytes.fromhex(thresholds)[0] if isinstance(thresholds, str) else 1
    keys = {s["key"] for s in account.get("signers", []) if s.get("weight", 0) > 0}
    if master > 0:
        keys.add(account["account_id"])
    return keys


def signer_findings(registry, accounts):
    findings = []
    if not registry:
        return ["signers: manifest has no signer registry; holders are unverified"]
    by_key = {}
    for entry in registry:
        key, account = entry.get("key"), entry.get("account")
        if not entry.get("holder") or not entry.get("custody"):
            findings.append(f"signers: {key} has no holder or custody recorded")
        if key in by_key:
            findings.append(f"signers: {key} is listed twice")
        by_key[key] = entry
    for label, account in accounts.items():
        live = active_keys(account)
        listed = {k for k, e in by_key.items() if e.get("account") == label}
        for key in sorted(live - listed):
            findings.append(f"signers: {label} key {key} is active on-chain but missing from the registry")
        for key in sorted(listed - live):
            findings.append(f"signers: {label} key {key} is in the registry but not active on-chain")
    holders = {}
    for entry in by_key.values():
        holders.setdefault(entry.get("holder"), []).append(entry.get("account"))
    for holder, roles in holders.items():
        if roles.count("manager") > 1:
            findings.append(f"signers: {holder} holds {roles.count('manager')} manager keys; each manager key needs its own holder")
        if "manager" in roles and "canceller" in roles:
            findings.append(f"signers: {holder} holds both manager and canceller keys")
    return findings


def multisig_findings(account, label):
    findings = []
    thresholds = account.get("thresholds")
    if isinstance(thresholds, str):
        raw = bytes.fromhex(thresholds)
        master, medium = raw[0], raw[2]
    else:
        master = account.get("master_key_weight", thresholds.get("master_weight") if thresholds else None)
        medium = thresholds.get("med_threshold") if thresholds else None
    signers = account.get("signers", [])
    weights = [master] + [s.get("weight", 0) for s in signers]
    active = [w for w in weights if w and w > 0]
    if medium is None or medium <= 0:
        findings.append(f"{label}: medium threshold is {medium}; one signature controls it")
    elif max(active, default=0) >= medium:
        findings.append(f"{label}: a single key of weight {max(active)} meets the medium threshold {medium}")
    if len(active) < 2:
        findings.append(f"{label}: has {len(active)} active signer(s); a multisig needs at least 2")
    if sum(active) < (medium or 0):
        findings.append(f"{label}: signer weights {sum(active)} cannot reach the medium threshold {medium}")
    return findings


CAP_MAX = 100_000 * 10**7
PILOT_EXPORTS = {"pilot_policy", "set_guardians", "raise_pool_cap", "lower_pool_cap",
                 "pause", "unpause", "freeze", "unfreeze", "set_admitted", "clawback",
                 "clawback_nonce", "retire_legacy_pilot_state", "asset_status", "set_asset_status",
                 "batch_verifier", "set_batch_verifier", "confidential_transfer_batch", "rekey", "rekey_verifier",
                 "set_rekey_verifier", "key_epoch", "authorize_clawback", "cancel_clawback",
                 "clawback_authorization", "asset_group"}
REMOVED_EXPORTS = {"business_deposits", "set_business_cap", "lower_business_cap"}
HALT_EXPORTS = {"emergency_halt", "lift_halt", "extend_halt", "timelock_halt", "settle_halt", "halt_status", "set_halt_config"}
HALT_FIELDS = ("window", "min_hold", "budget")
GROUP_EXPORTS = {"create_group", "group_of", "group_record", "pool_accounting", "outflow_limits", "outflow_used",
                 "lower_outflow_limit", "raise_outflow_limit", "reserve_exit", "cancel_exit", "expire_exit",
                 "exit_reservation", "migrate_member", "set_opening_net", "open_groups", "write_down_group",
                 "membership_allowance"}


def pilot_amount(value):
    if type(value) is int:
        amount = value
    elif isinstance(value, str) and value.isascii() and value.isdecimal():
        amount = int(value)
    else:
        raise ValueError("invalid cap")
    if not 0 <= amount <= CAP_MAX:
        raise ValueError("cap outside hard range")
    return amount


def pilot_value(key, value):
    if key == "cap":
        return pilot_amount(value)
    if key == "paused" and type(value) is bool:
        return value
    if key in ("admitted", "frozen", "guardians"):
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value) or len(value) != len(set(value)):
            raise ValueError("invalid or duplicate addresses")
        return sorted(value)
    raise ValueError("invalid pilot field")


def verify_pilot(expected, exported, read, token, asset, privileged):
    findings = []
    if not isinstance(expected, dict):
        return ["pilot: missing expected policy state in the manifest"]
    missing = PILOT_EXPORTS - exported
    if missing:
        findings.append(f"pilot: missing token exports {sorted(missing)}")
    leaking = REMOVED_EXPORTS & exported
    if leaking:
        findings.append(f"pilot: token still exports per-auditor amount views {sorted(leaking)}")
    live = read("token", token, "pilot_policy")
    if not isinstance(live, dict):
        return [*findings, "pilot: cannot read live policy state"]
    if "business_caps" in live:
        findings.append("pilot: live policy still publishes per-auditor caps")
    for key in ("cap", "paused", "admitted", "frozen", "guardians"):
        try:
            actual = pilot_value(key, live[key])
            wanted = pilot_value(key, expected[key])
        except (ValueError, KeyError, TypeError, OverflowError):
            findings.append(f"pilot: invalid or missing {key}")
            continue
        if actual != wanted:
            findings.append(f"pilot: {key} differs from the manifest")
        if key == "guardians":
            counts = (0,) if expected.get("staged") is True else (2, 3)
            if len(actual) not in counts or any(len(address) != 56 or not address.startswith("G") for address in actual):
                findings.append("pilot: guardian account shape disagrees with the deployment stage")
            if set(actual) & set(privileged):
                findings.append("pilot: guardian account overlaps an existing privileged role")
    if read("underlying asset", asset, "decimals") != 7:
        findings.append("pilot: underlying asset must use seven decimals")
    return findings + verify_halt(expected.get("halt"), exported, read, token)


def verify_halt(expected, exported, read, token):
    built = HALT_EXPORTS & exported
    if not built:
        return ["halt: required by the manifest but the token has no halt controls"] if expected is not None else []
    if built != HALT_EXPORTS:
        return [f"halt: token exports only {sorted(built)}"]
    if not isinstance(expected, dict):
        return ["halt: token has halt controls but the manifest has no pilot.halt section"]
    live = read("token", token, "halt_status")
    if not isinstance(live, dict) or not isinstance(live.get("config"), dict):
        return ["halt: cannot read live halt status"]
    findings = []
    for field in HALT_FIELDS:
        if live["config"].get(field) != expected.get(field):
            findings.append(f"halt: {field} is {live['config'].get(field)} ledgers, manifest says {expected.get(field)}")
    if live.get("halted") is not expected.get("halted", False):
        findings.append(f"halt: token halted state is {live.get('halted')}, manifest says {expected.get('halted', False)}")
    return findings


def amount(value):
    if type(value) is int:
        return value
    if isinstance(value, str) and value.lstrip("-").isdecimal():
        return int(value)
    raise ValueError("invalid amount")


def verify_groups(expected, exported, read, token):
    built = GROUP_EXPORTS & exported
    if not built:
        return ["groups: required by the manifest but the token has no group accounting"] if expected is not None else []
    if built != GROUP_EXPORTS:
        return [f"groups: token exports only {sorted(built)}"]
    if not isinstance(expected, dict):
        return ["groups: token has group accounting but the manifest has no groups section"]
    findings = []
    accounting = read("token", token, "pool_accounting")
    if not isinstance(accounting, dict):
        return ["groups: cannot read pool accounting"]
    try:
        reserve, credited, surplus = (amount(accounting[k]) for k in ("reserve", "credited", "surplus"))
    except (KeyError, ValueError):
        return ["groups: pool accounting is malformed"]
    if accounting.get("ready") is not expected.get("ready", True):
        findings.append(f"groups: migration state is ready={accounting.get('ready')}, manifest says {expected.get('ready', True)}")
    if surplus < 0 or reserve != credited + surplus:
        findings.append("groups: reserve does not cover credited group backing")
    limits = read("token", token, "outflow_limits")
    wanted = expected.get("outflow", {})
    for key in ("pool_daily", "group_daily"):
        live = limits.get(key) if isinstance(limits, dict) else None
        try:
            live_value = None if live is None else amount(live)
            want_value = None if wanted.get(key) is None else amount(wanted.get(key))
        except ValueError:
            findings.append(f"groups: invalid {key}")
            continue
        if live_value is None:
            findings.append(f"groups: {key} outflow limit is unset, so every payout is refused")
        if live_value != want_value:
            findings.append(f"groups: {key} outflow limit differs from the manifest")
    total = 0
    for group_id, declared in (expected.get("groups") or {}).items():
        record = read("token", token, "group_record", "--group_id", str(group_id))
        if not isinstance(record, dict):
            findings.append(f"groups: group {group_id} is missing")
            continue
        if record.get("owner") != declared.get("owner"):
            findings.append(f"groups: group {group_id} owner differs from the manifest")
        try:
            net = amount(record.get("net"))
        except ValueError:
            findings.append(f"groups: group {group_id} net is malformed")
            continue
        if net < 0:
            findings.append(f"groups: group {group_id} has negative backing")
        total += net
    if expected.get("groups") and expected.get("complete") is True and total != credited:
        findings.append("groups: declared groups do not account for all credited backing")
    return findings


def verify_business_accounts(manifest, chain, wasm_dir, read, token):
    findings = []
    declared = list(manifest.get("business_accounts") or [])
    for address in manifest.get("contracts", {}).get("business_accounts") or []:
        if not any(isinstance(d, dict) and d.get("address") == address for d in declared):
            declared.append({"address": address})
    if not declared:
        return findings
    local = hashlib.sha256((wasm_dir / "obiba_business_account.wasm").read_bytes()).hexdigest()
    for entry in declared:
        address = entry.get("address") if isinstance(entry, dict) else None
        if not isinstance(address, str):
            findings.append("business account: manifest entry has no address")
            continue
        label = f"business account {address[:8]}"
        if not {"signers", "threshold"} <= set(entry):
            findings.append(f"{label}: manifest does not declare its signers and threshold")
        try:
            live = chain.wasm_sha256(address)
        except (RuntimeError, KeyError) as error:
            findings.append(f"{label}: cannot fetch code ({error})")
            continue
        if live != local:
            findings.append(f"{label}: on-chain wasm differs from the local build")
        policy = read(label, address, "policy")
        if not isinstance(policy, dict):
            findings.append(f"{label}: cannot read policy")
            continue
        if policy.get("token") != token:
            findings.append(f"{label}: bound to a different token")
        signers = policy.get("signers") or []
        threshold = policy.get("threshold")
        if not isinstance(threshold, int) or threshold < 1 or threshold > len(signers) or len(set(signers)) != len(signers):
            findings.append(f"{label}: signer policy is invalid")
        if "signers" in entry and sorted(signers) != sorted(entry["signers"]):
            findings.append(f"{label}: signers differ from the manifest")
        if "threshold" in entry and threshold != entry["threshold"]:
            findings.append(f"{label}: threshold differs from the manifest")
        if "policy_version" in entry and read(label, address, "policy_version") != entry["policy_version"]:
            findings.append(f"{label}: policy version differs from the manifest")
    return findings


def guardian_findings(guardians, accounts, registry, others):
    findings = []
    keys = set()
    for label in ("manager", "canceller"):
        if label in accounts:
            keys |= active_keys(accounts[label])
    for guardian in guardians:
        if guardian in keys:
            findings.append(f"guardian: {guardian} is also a manager or canceller signing key")
        if guardian in others:
            findings.append(f"guardian: {guardian} also holds another privileged role")
    holders = {}
    for entry in registry or []:
        if isinstance(entry, dict) and entry.get("account") == "guardian":
            holder = str(entry.get("holder", "")).strip().casefold()
            if holder in holders:
                findings.append(f"guardian: one holder ({entry.get('holder')}) holds two guardian keys")
            holders[holder] = entry.get("key")
    return findings


def verify(manifest, chain, wasm_dir):
    c = manifest["contracts"]
    expect = manifest["config"]
    findings = []
    notes = []

    def check(condition, message):
        if not condition:
            findings.append(message)

    for name, wasm in CONTRACTS.items():
        local = hashlib.sha256((wasm_dir / f"{wasm}.wasm").read_bytes()).hexdigest()
        try:
            live = chain.wasm_sha256(c[name])
        except RuntimeError as error:
            findings.append(f"{name}: cannot fetch code ({error})")
            continue
        check(live == local, f"{name}: on-chain wasm {live} differs from the local build {local}")

    def read(label, contract, function, *args):
        try:
            return chain.view(contract, function, *args)
        except RuntimeError as error:
            findings.append(f"{label}: cannot call {function} ({error})")
            return None

    token, timelock, auditor, verifier = c["token"], c["timelock"], c["auditor"], c["verifier"]
    upgrader = read("token", token, "upgrader")
    check(upgrader == timelock, f"token: upgrader is {upgrader}, not the timelock {timelock}")
    check(read("token", token, "verifier") == verifier, "token: verifier is not the deployed ObibaZkVerifier")
    check(read("token", token, "auditor") == auditor, "token: auditor is not the deployed auditor")
    check(read("token", token, "underlying_asset") == expect["underlying_asset"], "token: underlying asset differs from the manifest")
    registrar = read("token", token, "registrar")
    check(registrar == expect.get("registrar"), f"token: registrar is {registrar}, manifest says {expect.get('registrar')}")
    check(expect.get("registrar") not in (expect["manager"], expect.get("canceller"), expect["executor"], timelock),
          "registrar: must be a separate account from the manager, canceller, executor and timelock")

    admin = read("timelock", timelock, "get_admin")
    check(admin == timelock, f"timelock: admin is {admin}, not the timelock itself")
    delay = read("timelock", timelock, "get_min_delay")
    check(delay == expect["min_delay"], f"timelock: min delay is {delay}, manifest says {expect['min_delay']}")
    check(isinstance(delay, int) and delay >= MIN_DELAY_FLOOR, f"timelock: min delay {delay} is below the {MIN_DELAY_FLOOR}-ledger floor")
    for role, members in (("proposer", [expect["manager"]]), ("canceller", [expect["canceller"]]), ("executor", [expect["executor"]])):
        try:
            live = role_members(chain, timelock, role)
        except RuntimeError as error:
            findings.append(f"timelock: cannot read {role} members ({error})")
            continue
        check(live == sorted(members), f"timelock: {role} members are {live}, expected {sorted(members)}")

    check(read("auditor", auditor, "governor") == timelock, "auditor: governor is not the timelock")
    key = read("auditor", auditor, "get_key", "--auditor_id", str(expect["auditor_id"]))
    check(key == expect["auditor_point"], "auditor: current key differs from the manifest")
    history = read("auditor", auditor, "key_history", "--auditor_id", str(expect["auditor_id"]))
    check(bool(history) and history[-1]["point"] == key, "auditor: key history does not end with the current key")
    check(read("auditor", auditor, "ledger") == token, "auditor: ledger is not the token, so account keys are not claimed")
    key_registrar = read("auditor", auditor, "registrar")
    compliance_registrar = read("auditor", auditor, "compliance_registrar")
    check(bool(key_registrar), "auditor: key registrar is not set")
    check(bool(compliance_registrar), "auditor: compliance registrar is not set")
    check(
        not compliance_registrar or compliance_registrar not in {key_registrar, timelock, read("token", token, "registrar")},
        "auditor: compliance registrar shares an address with another role",
    )

    for circuit, circuit_type in CIRCUITS.items():
        live = read("verifier", verifier, "get_verification_key", "--circuit_type", str(circuit_type))
        pinned = (ROOT / "testdata" / "vks" / f"{circuit}.vk.bin").read_bytes()
        check(isinstance(live, str) and bytes.fromhex(live) == pinned, f"verifier: {circuit} key differs from testdata/vks/{circuit}.vk.bin")

    declared = manifest.get("policy", {})
    try:
        exported = chain.functions(token)
    except RuntimeError as error:
        findings.append(f"token: cannot read interface ({error})")
        exported = set()
    for policy, names in POLICY_FUNCTIONS.items():
        built = sorted(exported & names)
        wanted = bool(declared.get(policy, False))
        if wanted and not built:
            findings.append(f"policy: {policy} is required by the manifest but the token does not implement it")
        elif built and not wanted:
            findings.append(f"policy: token exports {built} but the manifest does not declare {policy}")
        else:
            notes.append(f"policy: {policy} {'enabled' if built else 'not built'}")

    if "pilot" in manifest or "pilot_policy" in exported:
        findings += verify_pilot(
            manifest.get("pilot"), exported, read, token, expect["underlying_asset"],
            [expect["manager"], expect["canceller"], expect["executor"], expect.get("registrar")],
        )
        if isinstance(manifest.get("pilot"), dict) and manifest["pilot"].get("staged") is True:
            notes.append("pilot: staged, guardian configuration and activation still required")

    accounts = {}
    for label in ("manager", "canceller"):
        try:
            accounts[label] = chain.account(expect[label])
        except RuntimeError as error:
            findings.append(f"{label}: cannot read account ({error})")
    if "manager" in accounts:
        findings += multisig_findings(accounts["manager"], "manager")
    check(expect["canceller"] not in (expect["manager"], expect["executor"]), "canceller: must be a separate account from the manager and the executor")
    if len(accounts) == 2:
        shared = active_keys(accounts["manager"]) & active_keys(accounts["canceller"])
        check(not shared, f"canceller: shares signing keys with the manager: {sorted(shared)}")
        check(bool(active_keys(accounts["canceller"])), "canceller: has no active signing key")
        findings += signer_findings(manifest.get("signers"), accounts)
    findings += verify_groups(manifest.get("groups"), exported, read, token)
    findings += verify_business_accounts(manifest, chain, wasm_dir, read, token)
    if "pilot_policy" in exported:
        live = read("token", token, "pilot_policy")
        guardians = live.get("guardians", []) if isinstance(live, dict) else []
        findings += guardian_findings(guardians, accounts, manifest.get("signers"),
                                      {expect["manager"], expect["canceller"], expect["executor"], expect.get("registrar")})
    return findings, notes


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest")
    parser.add_argument("--source", required=True)
    parser.add_argument("--wasm-dir", default=str(WASM_DIR))
    args = parser.parse_args()
    manifest = json.loads(Path(args.manifest).read_text())
    findings, notes = verify(manifest, Chain(manifest["network"], args.source), Path(args.wasm_dir))
    for note in notes:
        print(f"NOTE {note}")
    for finding in findings:
        print(f"MISMATCH {finding}")
    if findings:
        print(f"{len(findings)} mismatch(es) on {manifest['network']}")
        raise SystemExit(1)
    print(f"deployment on {manifest['network']} matches the manifest and policy")


if __name__ == "__main__":
    main()
