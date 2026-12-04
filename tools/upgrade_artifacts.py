import hashlib
import subprocess
import sys
from pathlib import Path

ARTIFACTS = {
    "OBIBA_V1_TOKEN_WASM": ("CC26PFXQLB6FPPJKMIZFAI3YN2G62EUYBVQBDFLUEPTAHBCRULZIUTJH",
                            "2d3254d088fe1a4fa8348c1bfc09af5cd278ea75a7621544be474dfe60f2f3e1"),
    "OBIBA_PILOT_TOKEN_WASM": ("CBGPJKIXVWHS7COCZNCICCIC2L3GYBDKTG4MG32YQEZMJS5KOAIFSXXV",
                               "71562b43806c8c7d642ab794f55745bca28406ff1373c5c12e02a92628150cee"),
    "OBIBA_LEGACY_TOKEN_WASM": ("CAW6VJLLBBIMFWBX2S2GADGJ55XNI6WJHEKXIJBDDUNRVS6TMM4OSA53",
                                "5f48e979d44f8c74c2b96c32e512fac6275ebeb7d95046924822b3c2658bbd94"),
}


class ArtifactError(Exception):
    pass


def check(path, digest):
    actual = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    if actual != digest:
        raise ArtifactError(f"{path} has sha256 {actual}, expected {digest}")


def fetch(out_dir, network="testnet"):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    lines = []
    for name, (contract, digest) in ARTIFACTS.items():
        path = out / f"{digest[:16]}.wasm"
        if not path.exists():
            subprocess.run(["stellar", "contract", "fetch", "--id", contract, "--network", network, "-o", str(path)],
                           check=True, capture_output=True)
        try:
            check(path, digest)
        except ArtifactError:
            path.unlink()
            raise
        lines.append(f"export {name}={path.resolve()}")
    return lines


def main():
    try:
        print("\n".join(fetch(sys.argv[1] if len(sys.argv) > 1 else "target/upgrade-artifacts")))
    except (ArtifactError, subprocess.CalledProcessError) as error:
        print(f"upgrade artifact check failed: {error}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
