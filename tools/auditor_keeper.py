import argparse
import hashlib
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

EXTEND_LEDGERS = 518_400


class KeeperError(Exception):
    pass


class Stellar:
    def __init__(self, network, source):
        self.network = network
        self.source = source

    def run(self, *args, check=True):
        args = list(args)
        split = args.index("--") if "--" in args else len(args)
        command = ["stellar", *args[:split], "--network", self.network, *args[split:]]
        result = subprocess.run(command, capture_output=True, text=True)
        if check and result.returncode != 0:
            lines = result.stderr.strip().splitlines()
            raise KeeperError(lines[-1] if lines else f"stellar {args[0]} failed")
        return result

    def key_xdr(self, scval):
        result = subprocess.run(["stellar", "xdr", "encode", "--type", "ScVal"], input=json.dumps(scval),
                                capture_output=True, text=True, check=True)
        return result.stdout.strip()

    def latest_ledger(self):
        out = self.run("ledger", "latest", "--output", "json").stdout
        return int(json.loads(out)["sequence"])

    def fetch(self, contract, target):
        kind, value = target
        if kind == "code":
            args = ["ledger", "entry", "fetch", "contract-code", "--wasm-hash", value]
        elif kind == "instance":
            args = ["ledger", "entry", "fetch", "contract-data", "--contract", contract, "--instance"]
        else:
            args = ["ledger", "entry", "fetch", "contract-data", "--contract", contract, "--key-xdr", value,
                    "--durability", "persistent"]
        result = self.run(*args, "--output", "json", check=False)
        if result.returncode != 0:
            return None
        found = json.loads(result.stdout).get("entries") or []
        return found[0] if found else None

    def live_until(self, contract, target):
        entry = self.fetch(contract, target)
        return None if entry is None else entry.get("liveUntilLedgerSeq")

    def wasm_hash(self, contract):
        entry = self.fetch(contract, ("instance", None))
        if entry is None:
            raise KeeperError(f"{contract}: instance not found")
        return entry["val"]["contract_data"]["val"]["contract_instance"]["executable"]["wasm"]

    def view(self, contract, function, *args):
        out = self.run("contract", "invoke", "--id", contract, "--source-account", self.source, "--send=no",
                       "--", function, *args).stdout.strip()
        return json.loads(out) if out else None

    def target_args(self, contract, target):
        kind, value = target
        if kind == "code":
            return ["--wasm-hash", value]
        if kind == "instance":
            return ["--id", contract]
        return ["--id", contract, "--key-xdr", value, "--durability", "persistent"]

    def restore(self, contract, target):
        self.run("contract", "restore", *self.target_args(contract, target), "--source-account", self.source)

    def extend(self, contract, target, ledgers):
        self.run("contract", "extend", *self.target_args(contract, target), "--source-account", self.source,
                 "--ledgers-to-extend", str(ledgers))


def entries(stellar, contract, auditor_id):
    return {
        "code": ("code", stellar.wasm_hash(contract)),
        "instance": ("instance", None),
        f"History({auditor_id})": ("data", stellar.key_xdr({"vec": [{"symbol": "History"}, {"u32": auditor_id}]})),
        f"Key({auditor_id})": ("data", stellar.key_xdr({"vec": [{"symbol": "Key"}, {"u32": auditor_id}]})),
    }


def merge_backup(path, network, contract, auditor_id, history, ledger):
    versions = [{"version": i, "point": h["point"], "from_ledger": h["from_ledger"],
                 "sha256": hashlib.sha256(bytes.fromhex(h["point"])).hexdigest()} for i, h in enumerate(history)]
    if path.exists():
        old = json.loads(path.read_text())
        if (old["network"], old["contract"], old["auditor_id"]) != (network, contract, auditor_id):
            raise KeeperError(f"{path} belongs to another auditor")
        if old["versions"] != versions[: len(old["versions"])]:
            raise KeeperError(f"{path}: on-chain history no longer matches the backed-up versions")
    data = {
        "network": network,
        "contract": contract,
        "auditor_id": auditor_id,
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "exported_at_ledger": ledger,
        "versions": versions,
    }
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    tmp.replace(path)
    return len(versions)


def keep(stellar, contract, auditor_ids, backup_dir, ledgers):
    report = []
    latest = stellar.latest_ledger()
    for auditor_id in auditor_ids:
        targets = entries(stellar, contract, auditor_id)
        for name, target in targets.items():
            until = stellar.live_until(contract, target)
            if until is None:
                raise KeeperError(f"auditor {auditor_id}: {name} not found")
            if until < latest:
                stellar.restore(contract, target)
                report.append(f"restored {name} (live until {until}, ledger {latest}); now live until {stellar.live_until(contract, target)}")
        history = stellar.view(contract, "key_history", "--auditor_id", str(auditor_id))
        if not history:
            raise KeeperError(f"auditor {auditor_id}: empty key history")
        path = Path(backup_dir) / f"{stellar.network}-{contract}-{auditor_id}.json"
        count = merge_backup(path, stellar.network, contract, auditor_id, history, latest)
        report.append(f"backed up {count} version(s) of auditor {auditor_id} to {path}")
        for name, target in targets.items():
            stellar.extend(contract, target, ledgers)
            report.append(f"extended {name} to {stellar.live_until(contract, target)}")
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--network", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--auditor", required=True)
    parser.add_argument("--ids", required=True)
    parser.add_argument("--backup-dir", required=True)
    parser.add_argument("--ledgers", type=int, default=EXTEND_LEDGERS)
    parser.add_argument("--every", type=int, default=0)
    args = parser.parse_args()
    Path(args.backup_dir).mkdir(parents=True, exist_ok=True)
    stellar = Stellar(args.network, args.source)
    ids = [int(i) for i in args.ids.split(",")]
    while True:
        try:
            for line in keep(stellar, args.auditor, ids, args.backup_dir, args.ledgers):
                print(line, flush=True)
        except KeeperError as error:
            print(f"keeper failed: {error}", file=sys.stderr, flush=True)
            if not args.every:
                raise SystemExit(1)
        if not args.every:
            return
        time.sleep(args.every)


if __name__ == "__main__":
    main()
