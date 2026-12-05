#!/usr/bin/env python3
"""Replay recorded Rust Sumeragi traces through the Makoto reducer and compare every action.

    python3 compare.py                 # all scenarios, then every mutation control
    python3 compare.py --no-mutants    # scenarios only
    python3 compare.py --mutant NAME   # one mutation control
    python3 compare.py --scenario normal-4 --show 3

Traces (`traces/*.raw.gz`) were recorded from the Rust core (`crates/iroha_sumeragi`, feature
`sim`) by the private recorder described in FORMAT.md. Every `S`/`E` input line is replayed;
the reducer's `A` lines and `W` (next wakeup) must equal the recorded ones exactly, in order.

A mutation control copies the reducer into a scratch package, changes one rule and requires the
named scenario comparison to FAIL. The exit status is 0 only when every scenario matches and
every mutation control fails as intended.
"""
import argparse
import gzip
import os
import shutil
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.abspath(os.path.join(HERE, "..", ".."))
# kamotsu: $KAMOTSU, else the repository toolchain next to the libraries, else `kamotsu` on PATH.
_TOOLCHAIN = os.path.abspath(
    os.path.join(LIB, "..", "..", ".toolchain", "target-observer", "release", "kamotsu")
)
KAMOTSU = os.environ.get("KAMOTSU") or (
    _TOOLCHAIN if os.path.exists(_TOOLCHAIN) else shutil.which("kamotsu") or "kamotsu"
)
# Mutation scratch packages live under this package's (ignored) target directory.
SCRATCH = os.environ.get("SUMERAGI_MUTANT_DIR", os.path.join(HERE, "target", "mutants"))
SCENARIOS = [
    "normal-4",
    "normal-7",
    "normal-31",
    "silent-leader-4",
    "silent-leader-7",
    "lossy-4",
    "lossy-7",
    "restart-4",
    "restart-resume-4",
    "locked-4",
    "locked-7",
    "slow-clock-4",
    "slow-clock-7",
    "sparse-4",
    "idle-4",
    "churn-4",
    "iokill-4-0-21",
    "iokill-4-1-2",
    "iokill-4-2-14",
    "signing-failed-4",
    "publication-4",
    "divergent-4",
    "corrupt-record-4",
    "delete-record-4",
    "truncate-1-4",
    "truncate-3-4",
    "reject-4",
    "exec-fail-4",
    "abort-4",
    "equivocate-4",
    "equivocate-7",
    "invalid-4",
    "locked-lossy-4",
    "locked-lossy-7",
    "byz-over-aggregate-4",
    "byz-over-aggregate-7",
    "byz-short-qcs-4",
    "byz-short-qcs-7",
    "byz-tc-min-hq-4",
    "byz-replay-old-pqc-4",
    "byz-flood-4",
    "byz-forge-commit-qc-4",
    "byz-forge-votes-4",
    "byz-cpu-flood-4",
    "byz-stale-parent-4",
    "byz-race-proposals-4",
    "byz-rewrite-result-4",
    "byz-withhold-votes-4",
    "byz-hidden-pqc-4",
    "control-4",
    "delete-record-down-4",
    "byz-forge-echoes-4",
    "split-pqc-7",
    "forged-tc-4",
    "byz-forge-echoes-down-4",
    "slow-apply-4",
    "slow-apply-7",
    "tamper-payloads-4",
    "byz-forge-bodies-4",
    "byz-tamper-relay-4",
    "byz-forge-sync-4",
]
ZERO = "h" + "0" * 64

# Mutation controls: (name, rule, scenario that must fail, [(old, new)] source edits). Each
# edit site must occur exactly once in src/reducer.mkt.
MUTANTS = [
    (
        "quorum-minus-one",
        "quorum: certificates form from n - f - 1 votes",
        "normal-4",
        [("    count >= q_of(n)\n", "    count + 1 >= q_of(n)\n")],
    ),
    (
        "quorum-plus-one",
        "quorum: certificates need n - f + 1 votes",
        "silent-leader-4",
        [("    count >= q_of(n)\n", "    count >= q_of(n) + 1\n")],
    ),
    (
        "lock-frozen",
        "lock: the first PrepareQC of a height is never replaced by a higher view's",
        "locked-4",
        [("    !locked || view > lock_view\n", "    !locked\n")],
    ),
    (
        "tc-rule-inverted",
        "TC rule: a re-proposal must carry a block other than the TC's PrepareQC block",
        "locked-4",
        [
            (
                "    view == 0 || !carries || locked_block == block\n",
                "    view == 0 || !carries || locked_block != block\n",
            )
        ],
    ),
    (
        "timeout-no-growth",
        "view timeout: T(L) stays at t_base instead of growing by 1.5 per level",
        "locked-4",
        [
            (
                "        num = num * 3;\n        den = den * 2;\n        k += 1;\n",
                "        num = num * 2;\n        den = den * 2;\n        k += 1;\n",
            )
        ],
    ),
    (
        "join-rank-off-by-one",
        "view change: join at the f-th instead of the (f+1)-th highest timeout view",
        "slow-clock-4",
        [("let rank = f_of(s.n);", "let rank = f_of(s.n) - 1;")],
    ),
    (
        "execute-before-vote-dropped",
        "execute-before-vote: Prepare without a Valid execution result",
        "restart-resume-4",
        [
            (
                "    current && body && valid && !conflicting\n",
                "    current && body && !conflicting\n",
            )
        ],
    ),
    (
        "evidence-dedup-dropped",
        "evidence: a key already reported is reported again",
        "invalid-4",
        [
            (
                "    held < 3 * (3 * n + 1) && by_signer < 15 && !present\n",
                "    held < 3 * (3 * n + 1) && by_signer < 15\n",
            )
        ],
    ),
    (
        "evidence-signer-cap-zero",
        "evidence: the per-member cap admits nothing",
        "invalid-4",
        [
            (
                "    held < 3 * (3 * n + 1) && by_signer < 15 && !present\n",
                "    held < 3 * (3 * n + 1) && by_signer < 0 && !present\n",
            )
        ],
    ),
    (
        "sync-link-never",
        "sync: a buffered entry never links to the tip (no catch-up commits)",
        "truncate-1-4",
        [
            (
                "    parent == tip && parent_res == tip_res && epoch == current_epoch\n",
                "    parent == tip && parent_res != tip_res && epoch == current_epoch\n",
            )
        ],
    ),
    (
        "sync-shape-height-inverted",
        "sync: an entry is accepted only if its CommitQC height differs from its header's",
        "churn-4",
        [
            (
                "        && qc_height == header_height\n",
                "        && qc_height != header_height\n",
            )
        ],
    ),
    (
        "vote-verdict-ignored",
        "signatures: a vote whose signature does not verify enters the pool",
        "byz-forge-votes-4",
        [("            if !signature_counts(x.ok) {\n                return;\n            }\n", "")],
    ),
    (
        "qc-verdict-ignored",
        "signatures: a certificate whose aggregate does not verify is accepted",
        "byz-forge-commit-qc-4",
        [
            (
                "    configured && in_epoch && signers == q && verdict\n}",
                "    configured && in_epoch && signers == q\n}",
            )
        ],
    ),
    (
        "tc-verdict-ignored",
        "signatures: a TC whose aggregate does not verify is accepted",
        "forged-tc-4",
        [("entries == q && verdict && (!carries", "entries == q && (!carries")],
    ),
    (
        "timeout-verdict-ignored",
        "signatures: a timeout vote whose signature does not verify is counted",
        "byz-cpu-flood-4",
        [
            (
                "            if !signature_counts(t.ok) {\n                return;\n            }\n            if t.high.some && s.high_pqc",
                "            if t.high.some && s.high_pqc",
            )
        ],
    ),
    (
        "proposal-signer-unchecked",
        "signatures: a proposal signed by a key other than the view leader's is held",
        "byz-race-proposals-4",
        [
            (
                "            if !proposal_signer_counts(exact, p.sig_seat, leader(s.topo, w)) {\n                return;\n            }\n",
                "",
            )
        ],
    ),
    (
        "echo-verdict-ignored",
        "R2: a probe echo whose signature does not verify counts toward anchoring",
        "byz-forge-echoes-down-4",
        [("    if !signature_counts(ok) {\n        return;\n    }\n    s.probe_some[k] = true;", "    s.probe_some[k] = true;")],
    ),
    (
        "anchoring-threshold-low",
        "R2: 2f fresh echoes anchor (2f + 1 are needed)",
        "delete-record-down-4",
        [("    replies >= 2 * f + 1\n", "    replies >= 2 * f\n")],
    ),
    (
        "rejected-manifest-times-out",
        "SR35: a rejected manifest counts as a leader defect and signs a timeout",
        "byz-tamper-relay-4",
        [
            (
                "    let b = sb_find(&s, h.height);\n    let buffered = b < 32;\n",
                "    if s.held.some && s.held.bh == mhash && s.held.view == s.view {\n"
                "        let mut k = call(OP_SIGN_TIMEOUT);\n        k.a = s.view;\n"
                "        go(&mut s, &mut o, k);\n    }\n"
                "    let b = sb_find(&s, h.height);\n    let buffered = b < 32;\n",
            )
        ],
    ),
    (
        "lock-non-strict",
        "lock: an equal-view PrepareQC with another signer set replaces the lock",
        "split-pqc-7",
        [("    !locked || view > lock_view\n", "    !locked || view >= lock_view\n")],
    ),
    (
        "control-stale-accepted",
        "application control: a partial or completion for another parent result is accepted",
        "control-4",
        [
            (
                "parent == tip_block && parent_result == tip_result && len > 0\n",
                "parent == tip_block && len > 0\n",
            )
        ],
    ),
    (
        "control-rate-unlimited",
        "application control: a member's partials reach the application more than once per interval",
        "control-4",
        [
            (
                "    if s.cr_some[m] && s.now < sadd(s.cr_at[m], s.local.rebroadcast) {\n        return;\n    }\n",
                "",
            )
        ],
    ),
    (
        "persist-before-send-dropped",
        "persist-before-send: the Prepare reservation is not persisted before the vote",
        "normal-4",
        [
            (
                "            s.safety.prep_res = res;\n            persist(&mut s, &mut o);\n",
                "            s.safety.prep_res = res;\n",
            )
        ],
    ),
]


def run(cmd, **kw):
    return subprocess.run(cmd, **kw)


def build(pkg):
    p = run([KAMOTSU, "--package", pkg, "build"], capture_output=True, text=True)
    binary = os.path.join(pkg, "target", "debug", "sumeragi_reducer_replay")
    if p.returncode != 0 or not os.path.exists(binary):
        sys.stdout.write(p.stdout + p.stderr)
        raise SystemExit(f"build failed: {pkg}")
    return binary


def load(name):
    path = os.path.join(HERE, "traces", name + ".raw.gz")
    with gzip.open(path, "rt") as f:
        return f.read().split("\n")


def parse(lines):
    """Records in trace order: (replica, kind, words, expected_actions, expected_wakeup)."""
    header = lines[0]
    if not header.startswith("# scenario ") or "run ok" not in header:
        raise SystemExit(f"unexpected trace header: {header}")
    records = []
    replica = None
    cur = None
    for line in lines[1:]:
        if not line:
            continue
        tag, _, rest = line.partition(" ")
        if tag == "R":
            replica = int(rest)
        elif tag in ("S", "E"):
            cur = [replica, 1 if tag == "S" else 2, rest.split(), [], None]
            records.append(cur)
        elif tag == "A":
            cur[3].append(rest.split())
        elif tag == "W":
            cur[4] = rest
        elif tag == "C":
            pass
        else:
            raise SystemExit(f"unexpected trace line: {line[:80]}")
    return records


def token_map(records):
    hashes = set([ZERO])
    for r in records:
        for w in r[2]:
            if w.startswith("h"):
                hashes.add(w)
        for a in r[3]:
            for w in a:
                if w.startswith("h"):
                    hashes.add(w)
    ordered = sorted(hashes)
    ids = {h: i for i, h in enumerate(ordered)}
    assert ids[ZERO] == 0
    return ids


def word(ids, w):
    return ids[w] if w.startswith("h") else int(w)


def replay(binary, records, ids):
    data = bytearray()
    for r in records:
        words = [word(ids, w) for w in r[2]]
        data += struct.pack("<QQ", r[1], len(words))
        data += struct.pack(f"<{len(words)}Q", *words)
    p = subprocess.run([binary], input=bytes(data), capture_output=True)
    out = p.stdout.decode().split("\n")
    blocks = []
    cur = []
    unsupported = False
    for line in out:
        if line.startswith("A"):
            cur.append([int(x) for x in line.split()[1:]])
        elif line == "X":
            unsupported = True
        elif line.startswith("W "):
            blocks.append((cur, int(line[2:]), unsupported))
            cur = []
            unsupported = False
    return blocks, p.returncode


def compare(binary, name, show=1, quiet=False):
    records = parse(load(name))
    ids = token_map(records)
    blocks, code = replay(binary, records, ids)
    inputs = len(records)
    matched_inputs = 0
    expected_actions = 0
    matched_actions = 0
    shown = 0
    first = None
    for i, r in enumerate(records):
        want = [[word(ids, w) for w in a] for a in r[3]]
        want_w = int(r[4])
        expected_actions += len(want)
        if i >= len(blocks):
            if first is None:
                first = (i, r, want, want_w, None)
            continue
        got, got_w, unsup = blocks[i]
        if got == want and got_w == want_w and not unsup:
            matched_inputs += 1
            matched_actions += len(want)
        else:
            if first is None:
                first = (i, r, want, want_w, blocks[i])
            if shown < show and not quiet:
                shown += 1
                print(f"  divergence at input {i} (replica {r[0]}, {'S' if r[1] == 1 else 'E'} {' '.join(r[2][:6])} ...)")
                for k in range(max(len(want), len(got))):
                    a = want[k] if k < len(want) else None
                    b = got[k] if k < len(got) else None
                    mark = "  " if a == b else "!="
                    print(f"    {mark} rust   {a}")
                    if a != b:
                        print(f"       makoto {b}")
                if got_w != want_w:
                    print(f"    != wakeup rust {want_w} makoto {got_w}")
                if unsup:
                    print("    makoto reported the input outside its scope")
    ok = matched_inputs == inputs and code == 0 and len(blocks) == inputs
    if not quiet:
        print(
            f"{'PASS' if ok else 'FAIL'} {name}: inputs {matched_inputs}/{inputs}, "
            f"actions {matched_actions}/{expected_actions} (exit {code})"
        )
    return ok, matched_inputs, inputs, matched_actions, expected_actions


def mutant_package(name, edits):
    root = os.path.join(SCRATCH, name)
    if os.path.exists(root):
        shutil.rmtree(root)
    lib = os.path.join(root, "lib")
    os.makedirs(os.path.join(lib, "src"))
    for f in ("reducer.spec.mkt", "reducer.mkt"):
        shutil.copy(os.path.join(LIB, "src", f), os.path.join(lib, "src", f))
    with open(os.path.join(lib, "Kamotsu.toml"), "w") as f:
        f.write(
            '[package]\nname = "iroha_sumeragi"\nversion = "0.1.0"\nedition = "2027"\n\n'
            '[toolchain]\nmakoto = "0.1.0"\n\n[library]\nmodules = ["reducer"]\n'
        )
    path = os.path.join(lib, "src", "reducer.mkt")
    src = open(path).read()
    for old, new in edits:
        if src.count(old) != 1:
            raise SystemExit(f"mutant {name}: edit site found {src.count(old)} times: {old!r}")
        src = src.replace(old, new)
    open(path, "w").write(src)
    binpkg = os.path.join(root, "replay")
    os.makedirs(os.path.join(binpkg, "src"))
    shutil.copy(os.path.join(HERE, "src", "main.mkt"), os.path.join(binpkg, "src", "main.mkt"))
    toml = open(os.path.join(HERE, "Kamotsu.toml")).read().replace('path = "../.."', 'path = "../lib"')
    open(os.path.join(binpkg, "Kamotsu.toml"), "w").write(toml)
    return root, binpkg


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", action="append")
    ap.add_argument("--mutant", action="append")
    ap.add_argument("--no-mutants", action="store_true")
    ap.add_argument("--show", type=int, default=1)
    ap.add_argument("--binary")
    args = ap.parse_args()
    all_ok = True
    if not args.mutant:
        binary = args.binary or build(HERE)
        names = args.scenario or SCENARIOS
        totals = [0, 0, 0, 0]
        passed = 0
        for name in names:
            ok, mi, ni, ma, na = compare(binary, name, args.show)
            passed += ok
            all_ok &= ok
            for k, v in enumerate((mi, ni, ma, na)):
                totals[k] += v
        print(
            f"scenarios matching Rust: {passed}/{len(names)}; inputs {totals[0]}/{totals[1]}; "
            f"actions {totals[2]}/{totals[3]}"
        )
    if args.no_mutants or args.scenario:
        return 0 if all_ok else 1
    selected = [m for m in MUTANTS if not args.mutant or m[0] in args.mutant]
    killed = 0
    for name, rule, scenario, edits in selected:
        root, binpkg = mutant_package(name, edits)
        binary = build(binpkg)
        ok, mi, ni, ma, na = compare(binary, scenario, show=0, quiet=True)
        status = "fails as intended" if not ok else "SURVIVED (control did not fail)"
        print(f"mutant {name} [{rule}] -> {scenario}: inputs {mi}/{ni}, actions {ma}/{na}: {status}")
        killed += not ok
        all_ok &= not ok
        shutil.rmtree(root)
    print(f"mutation controls failing as intended: {killed}/{len(selected)}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
