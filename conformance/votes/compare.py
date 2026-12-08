"""Compare authenticated intake and canonical QC publication against Rust, entirely offline."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def compile_reference(rlib, iroha, destination):
    deps = rlib.parent
    stamps = deps.parent / ".fingerprint"
    entry = stamps / rlib.stem.removeprefix("lib") / "lib-iroha_core.json"
    args = ["rustc", "--edition=2024", HERE / "reference.rs", "-L", f"dependency={deps}",
            "--extern", f"iroha_core={rlib}"]
    for _, name, _, checksum in json.loads(entry.read_text())["deps"]:
        if name in {"iroha_crypto", "iroha_sumeragi", "norito"}:
            identity = checksum.to_bytes(8, "little").hex()
            origin = next(p for p in stamps.glob(f"*/lib-{name}") if p.read_text().strip() == identity)
            suffix = origin.parent.name.rsplit("-", 1)[1]
            args.extend(["--extern", f"{name}={deps}/lib{name}-{suffix}.rlib"])
    for native in (deps.parent / "build").glob("*/out"):
        args.extend(["-L", f"native={native}"])
    subprocess.run([*args, "-o", destination], cwd=iroha, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--core", required=True, type=Path, help="compiled stock iroha_core rlib")
    parser.add_argument("--iroha", required=True, type=Path, help="matching Rust checkout")
    args = parser.parse_args()
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    with tempfile.TemporaryDirectory(prefix="makoto-vote-quorum-") as temp:
        out = Path(temp)
        compile_reference(args.core.resolve(), args.iroha.resolve(), out / "reference")
        subprocess.run([out / "reference", out], check=True)
        for n in (4, 10, 31):
            for phase in ("prepare", "commit"):
                wire = (out / f"{n}-{phase}.bin").read_bytes()
                subprocess.run([HERE / "target/debug/vote_quorum"], input=wire, check=True)
                print(f"{n}-seat {phase}: intake decisions, first quorum and later exact-quorum retry frames matched", flush=True)


if __name__ == "__main__":
    main()
