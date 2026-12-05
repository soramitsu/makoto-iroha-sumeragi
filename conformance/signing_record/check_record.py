#!/usr/bin/env python3
"""Check the durable signing record (`store/src/signing_record.mkt`, spec §7.4) against the recorded
Rust runs and on real files.

Trace check: every recorded scenario is replayed through the Makoto reducer by
`sumeragi_signing_record trace`, which runs each `Persist` through the store on the crash model
and performs a step's actions in order, nothing after a persist that did not report durable.
After every plan step it reports what a restart would restore under every subset of unsynced
directory operations. This script requires, at every such crash point:

  I1  the restored record is the newest one reported durable or the one being written (only
      the latter once it was reported durable), with its exact payload; never absent once a
      record existed, never corrupt, never older;
  I2  every signed message performed so far in this process lifetime (own proposals, votes and
      timeouts, and certificates carrying the replica's signature) is covered by the restored
      record in the sense of §7.4 O-PBS (after a recorded deletion, R2, forwarded certificates
      are exempt: their covering record was deleted by the scenario);

and at every recorded restart that the restored record equals the one the Rust run restarted
from (the persists the recorded replica completed are completed; an in-flight one crashes before
its link; recorded damage or deletion is applied while the replica is down). Over each replica's
whole run, across restarts, no two of its own signed messages conflict (one Prepare and one
Commit per height and view, one proposal per height and view, one timeout per height and view
with one carried PrepareQC, and no Prepare or Commit at a view at or below a timeout it sent at
that height when it first signs it).

File check: `sumeragi_signing_record files <dir>` exercises the file executor in an empty
directory: the exclusive lock, persist and reopen, removal of the older generation, a stale stage,
a leftover older generation, a damaged newest generation and a malformed generation name.

Mutation controls change one rule each and must fail.

Usage: check_record.py [--scenario NAME]... [--no-mutants] [--mutant NAME]... [--binary PATH]
"""
import argparse, os, re, shutil, struct, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.dirname(os.path.dirname(HERE))
LIBS = os.path.dirname(LIB)
sys.path.insert(0, os.path.join(HERE, "..", "reducer"))
import compare as C  # noqa: E402

KAMOTSU = C.KAMOTSU
ALL = (1 << 64) - 1
CORRUPT_CODE = ALL
WRONG_CODE = ALL - 1
UNREADABLE_CODE = ALL - 2

MUTANTS = [
    ("durable-before-directory-sync", "durability is reported before the directory sync",
     "spec", [("pub const DURABLE_STEP: usize = 7;", "pub const DURABLE_STEP: usize = 6;")]),
    ("link-before-stage-sync", "the stage is linked before its bytes are synced", "lib",
     [("    } else if step == 3 {\n        OP_SYNC_STAGE", "    } else if step == 3 {\n        OP_LINK"),
      ("    } else if step == 5 {\n        OP_LINK", "    } else if step == 5 {\n        OP_SYNC_STAGE")]),
    ("previous-removed-before-durable", "the older generation is removed before the directory sync",
     "lib", [("    if step == 0 || step == 6 {\n        OP_UNLINK_STAGE",
              "    if step == 0 || step == 8 {\n        OP_UNLINK_STAGE"),
             ("    } else if step == 8 {\n        OP_UNLINK_PREVIOUS",
              "    } else if step == 6 {\n        OP_UNLINK_PREVIOUS")]),
    ("checksum-unverified", "restore accepts an envelope whose checksum differs", "lib",
     [("        if bytes[n - 32 + i] != sum[i] {", "        if bytes[n - 32 + i] != sum[i] && false {")]),
    ("damaged-treated-as-absent", "a damaged newest generation restores as absent", "lib",
     [("    if !opened.ok {\n        st.state = CORRUPT;\n        return Restored { state: CORRUPT, len: 0, generation: newest };",
       "    if !opened.ok {\n        st.state = ABSENT;\n        return Restored { state: ABSENT, len: 0, generation: 0 };"),
      ("    if !opened.ok {\n        return Restored { state: CORRUPT, len: 0, generation: newest };",
       "    if !opened.ok {\n        return Restored { state: ABSENT, len: 0, generation: 0 };")]),
    ("stale-stage-kept", "a stale stage is not removed before the stage is created", "lib",
     [("    if step == 0 || step == 6 {\n        OP_UNLINK_STAGE", "    if step == 6 {\n        OP_UNLINK_STAGE")]),
    ("send-after-failed-persist", "the driver performs actions after a persist that did not report durable",
     "driver", [("                    } else {\n                        h.down = true;\n                    }",
                 "                    } else {\n                        h.done += 0;\n                    }")]),
]


def run(cmd, **kw):
    return subprocess.run(cmd, **kw)


def build(pkg):
    p = run([KAMOTSU, "--package", pkg, "build"], capture_output=True, text=True)
    binary = os.path.join(pkg, "target", "debug", "sumeragi_signing_record")
    if p.returncode != 0 or not os.path.exists(binary):
        sys.stdout.write(p.stdout + p.stderr)
        raise SystemExit(f"build failed: {pkg}")
    return binary


# --- word formats (S and A lines: no verdict words) ---------------------------------------

def qc(w, i):
    if w[i] == 0:
        return None, i + 1
    return {"commit": w[i + 1], "height": w[i + 2], "view": w[i + 3], "bh": w[i + 4],
            "res": w[i + 5], "signers": w[i + 6], "words": tuple(w[i:i + 7])}, i + 7


def tc(w, i):
    if w[i] == 0:
        return None, i + 1
    height, view, k = w[i + 1], w[i + 2], w[i + 3]
    signers = [w[i + 4 + 3 * j] for j in range(k)]
    high, j = qc(w, i + 4 + 3 * k)
    return {"height": height, "view": view, "signers": signers, "high": high}, j


def header(w, i):
    bh, height, view, proposer = w[i], w[i + 1], w[i + 2], w[i + 3]
    nskip = w[i + 10]
    return {"bh": bh, "height": height, "view": view, "proposer": proposer}, i + 11 + nskip + 1


def record(w):
    r = {"height": w[0]}
    r["parent"], i = qc(w, 1)
    if w[i] == 1:
        view, bh = w[i + 1], w[i + 2]
        _, i = tc(w, i + 3)
        r["prop"] = (view, bh)
    else:
        r["prop"], i = None, i + 1
    i += 1
    if w[i] == 1:
        r["prep"], i = (w[i + 1], w[i + 2], w[i + 3]), i + 4
    else:
        r["prep"], i = None, i + 1
    i += 1
    if w[i] == 1:
        view = w[i + 1]
        carried, i = qc(w, i + 2)
        r["tmo"] = (view, carried["words"] if carried else None)
    else:
        r["tmo"], i = None, i + 1
    r["lock"], i = qc(w, i)
    r["high_tc"], i = tc(w, i)
    if i != len(w):
        raise ValueError(f"record has {len(w) - i} trailing words")
    return r


def record_offset(w):
    n = w[1]
    i = 11 + 12 + 5 + 3
    if w[i] == 1:
        _, i = header(w, i + 1)
    else:
        i += 1
    _, i = qc(w, i)
    i += 1 + 2 * w[i]
    i += n
    nrecent = w[i]
    i += 1
    for _ in range(nrecent):
        i += 2 + w[i + 1]
    return i


def bit(bits, seat):
    return seat is not None and seat < 64 and (bits >> seat) & 1 == 1


def signed(msg, me):
    """(own direct signatures, certificate signatures) carried by a message: tuples
    ('prep', h, v, bh, res), ('commit', h, v, bh), ('tmo', h, v, carried qc or None),
    ('prop', h, v, bh)."""
    direct, certs = [], []

    def from_qc(q):
        if q and bit(q["signers"], me):
            if q["commit"]:
                certs.append(("commit", q["height"], q["view"], q["bh"]))
            else:
                certs.append(("prep", q["height"], q["view"], q["bh"], q["res"]))

    def from_tc(t):
        if t:
            if me in t["signers"]:
                certs.append(("tmo", t["height"], t["view"], None))
            from_qc(t["high"])

    kind = msg[0]
    if kind == 0:
        justify, i = tc(msg, 4)
        parent, i = qc(msg, i)
        hd, _ = header(msg, i)
        if hd["proposer"] == me:
            direct.append(("prop", msg[1], msg[2], msg[3]))
        from_tc(justify)
        from_qc(parent)
    elif kind == 1:
        commit, h, v, bh, res, signer = msg[1:7]
        if signer == me:
            direct.append(("commit", h, v, bh) if commit else ("prep", h, v, bh, res))
    elif kind == 2:
        from_qc(qc(msg, 1)[0])
    elif kind == 3:
        h, v = msg[1], msg[2]
        carried, i = qc(msg, 3)
        if msg[i] == me:
            direct.append(("tmo", h, v, carried["words"] if carried else None))
        from_qc(carried)
    elif kind == 4:
        from_tc(tc(msg, 1)[0])
    elif kind == 5:
        committed, i = qc(msg, 3)
        high, i = qc(msg, i)
        cert, i = tc(msg, i)
        from_qc(committed)
        from_qc(high)
        from_tc(cert)
    return direct, certs


def message_of(action):
    if action[0] == 2:
        return action[2:]
    if action[0] == 3:
        return action[2 + action[1]:]
    return None


def covers(rec, s):
    """§7.4 O-PBS: a durable record covers a signature at the same height and entry, a later
    entry of the same kind at a higher view, or a higher height; a Commit at (h, v) is covered by
    a record at h whose lock has view >= v."""
    kind, h = s[0], s[1]
    if rec["height"] != h:
        return rec["height"] > h
    if kind == "prep":
        p = rec["prep"]
        return p is not None and (p[0] > s[2] or p == (s[2], s[3], s[4]))
    if kind == "prop":
        p = rec["prop"]
        return p is not None and (p[0] > s[2] or p == (s[2], s[3]))
    if kind == "tmo":
        t = rec["tmo"]
        return t is not None and (t[0] > s[2] or (t[0] == s[2] and (s[3] is None or t[1] == s[3])))
    lock = rec["lock"]
    return lock is not None and lock["height"] == h and lock["view"] >= s[2]


# --- trace check ---------------------------------------------------------------------------

def plan(records):
    """Per S record: (fresh, offset, budget for the lifetime it starts, directive applied at it)."""
    starts = [i for i, r in enumerate(records) if r[1] == 1]
    info = {}
    prev_replica = None
    for k, i in enumerate(starts):
        r = records[i]
        off = record_offset(r[2])
        fresh = r[0] != prev_replica
        prev_replica = r[0]
        info[i] = [fresh, off, ALL, 0]
    for k, i in enumerate(starts):
        nxt = starts[k + 1] if k + 1 < len(starts) else None
        if nxt is None or records[nxt][0] != records[i][0]:
            continue
        persists = [a[1:] for r in records[i:nxt] for a in r[3] if a[0] == 0]
        w = records[nxt][2]
        off = info[nxt][1]
        state = w[off]
        if state == 1:
            rw = w[off + 1:]
            js = [j + 1 for j, p in enumerate(persists) if p == rw]
            start_w = records[i][2]
            soff = info[i][1]
            if js:
                info[i][2] = js[-1]
            elif start_w[soff] == 1 and start_w[soff + 1:] == rw:
                info[i][2] = 0
            else:
                raise SystemExit(f"restart record at input {nxt} matches no record of the previous lifetime")
        else:
            info[i][2] = len(persists)
            info[nxt][3] = 1 if state == 2 else 2
    return info


def encode(records, ids, info):
    data = bytearray()
    for i, r in enumerate(records):
        words = [C.word(ids, w) for w in r[2]]
        if r[1] == 1:
            fresh, off, budget, directive = info[i]
            head = [budget, off] if fresh else [directive, budget, off]
            kind = 1 if fresh else 3
            words = head + words
        else:
            kind = 2
        data += struct.pack("<QQ", kind, len(words))
        data += struct.pack(f"<{len(words)}Q", *words)
    return bytes(data)


class Failure(Exception):
    pass


def check_trace(binary, name, quiet=False):
    raw = C.parse(C.load(name))
    ids = C.token_map(raw)
    records = [(r[0], r[1], [C.word(ids, w) for w in r[2]], [[C.word(ids, w) for w in a] for a in r[3]])
               for r in raw]
    info = plan(records)
    p = run([binary, "trace"], input=encode(raw, ids, info), capture_output=True)
    lines = p.stdout.decode().split("\n")
    stats = dict(persists=0, installs=0, crashes=0, points=0, outcomes=0, restarts=0, matched=0,
                 sends=0, direct=0, exempt=0, problems=[])

    def problem(text):
        if len(stats["problems"]) < 5:
            stats["problems"].append(text)
        raise Failure(text)

    blocks, cur = [], []
    for line in lines:
        if not line:
            continue
        cur.append(line)
        if line.startswith("N "):
            blocks.append(cur)
            cur = []
    try:
        if p.returncode != 0 or len(blocks) != len(records) or cur:
            problem(f"harness exit {p.returncode}, {len(blocks)} blocks for {len(records)} inputs")
        history = {}  # replica -> own direct signatures in order
        st = None
        for idx, (r, block) in enumerate(zip(records, blocks)):
            replica, kind, words, actions = r
            if kind == 1:
                fresh, off, budget, directive = info[idx]
                me = words[3] if words[2] == 1 else None
                if fresh:
                    st = dict(gen_words={}, durable=0, codes=[0], sends=[], down=False, me=me, exempt=False)
                else:
                    # After a recorded deletion (R2) the certificates the replica still forwards
                    # carry signatures whose covering record the scenario deleted; storage loss is
                    # outside O-PBS, so only its own new signatures are checked.
                    st.update(sends=[], down=False, me=me, exempt=directive == 2)
            hist = history.setdefault(replica, [])
            pending_words = None
            pending_gen = None
            from_action = False
            after_d = False
            next_idx = 0
            performed = 0

            def perform_until(end):
                nonlocal next_idx, performed
                for a in actions[next_idx:end]:
                    performed += 1
                    msg = message_of(a)
                    if msg is None:
                        continue
                    direct, certs = signed(msg, st["me"])
                    for s in direct:
                        hist.append(s)
                        stats["direct"] += 1
                    if st["exempt"]:
                        stats["exempt"] += len(certs)
                        certs = []
                    for s in direct + certs:
                        st["sends"].append(s)
                        stats["sends"] += 1
                        for code in st["codes"]:
                            if code == 0 or code not in st["gen_words"] or not covers(record(st["gen_words"][code]), s):
                                problem(f"input {idx}: {s} performed while a crash restores {code}")
                next_idx = max(next_idx, end)

            for line in block:
                tag, _, rest = line.partition(" ")
                if tag == "R":
                    match, state, gen = (int(x) for x in rest.split())
                    stats["restarts"] += 1
                    off = info[idx][1]
                    if not match:
                        problem(f"input {idx}: restart restored state {state} generation {gen}, "
                                f"the recorded run restarted from state {words[off]}")
                    stats["matched"] += 1
                    st["durable"] = gen if state == 1 else 0
                    if state == 1:
                        st["gen_words"][gen] = words[off + 1:]
                    st["codes"] = [st["durable"]] if state == 1 else [0]
                elif tag == "I":
                    off = info[idx][1]
                    pending_words = words[off + 1:]
                    from_action = False
                    stats["installs"] += 1
                elif tag == "A":
                    a = int(rest)
                    if st["down"]:
                        problem(f"input {idx}: a persist after the lifetime stopped")
                    perform_until(a)
                    pending_words = actions[a][1:]
                    from_action = True
                    next_idx = a + 1
                elif tag == "P":
                    pending_gen = int(rest)
                    if pending_words is None:
                        problem(f"input {idx}: persist without a record")
                    st["gen_words"][pending_gen] = pending_words
                    after_d = False
                    stats["persists"] += 1
                elif tag == "D":
                    after_d = True
                elif tag == "K":
                    parts = [int(x) for x in rest.split()]
                    codes = parts[1:]
                    stats["points"] += 1
                    stats["outcomes"] += len(codes)
                    allowed = {pending_gen} if after_d else {pending_gen, st["durable"]}
                    for code in codes:
                        if code not in allowed:
                            problem(f"input {idx}: after step {parts[0]} of generation {pending_gen} a crash "
                                    f"restores {code} (allowed {sorted(allowed)})")
                        if code == 0:
                            if st["sends"]:
                                problem(f"input {idx}: a crash loses every record after signed sends")
                            continue
                        rec = record(st["gen_words"][code])
                        for s in st["sends"]:
                            if not covers(rec, s):
                                problem(f"input {idx}: after step {parts[0]} a crash restores generation {code}, "
                                        f"which does not cover performed {s}")
                    st["codes"] = codes
                    if after_d and parts[0] == 9:
                        # The plan completed: the generation is the newest durable one, and older
                        # heights are covered by every later record.
                        st["durable"] = pending_gen
                        rec = record(st["gen_words"][pending_gen])
                        st["sends"] = [s for s in st["sends"] if s[1] >= rec["height"]]
                        if from_action:
                            performed += 1
                elif tag == "X":
                    st["down"] = True
                    stats["crashes"] += 1
                elif tag == "F":
                    problem(f"input {idx}: persist failed ({rest})")
                elif tag == "N":
                    if not st["down"]:
                        perform_until(len(actions))
                    if int(rest) != performed:
                        problem(f"input {idx}: harness performed {rest} actions, expected {performed}")
                else:
                    problem(f"unexpected harness line {line!r}")
        for replica, hist in history.items():
            conflicts(hist, problem, replica)
    except Failure:
        pass
    ok = not stats["problems"]
    if not quiet:
        print(f"{'PASS' if ok else 'FAIL'} {name}: persists {stats['persists']} (installations "
              f"{stats['installs']}, in-flight crashes {stats['crashes']}), crash points {stats['points']} "
              f"({stats['outcomes']} outcomes), restarts {stats['matched']}/{stats['restarts']}, "
              f"signed sends {stats['sends']} ({stats['direct']} own, {stats['exempt']} exempt after deletion)")
        for text in stats["problems"]:
            print("  " + text)
    return ok, stats


def conflicts(hist, problem, replica):
    seen = {}
    fence = {}
    for s in hist:
        kind, h, v = s[0], s[1], s[2]
        key = (kind, h, v)
        value = s[3:]
        if key in seen:
            # A rebroadcast repeats the signature; it must be the same one.
            if seen[key] != value:
                problem(f"replica {replica}: conflicting {kind} at height {h} view {v}: {seen[key]} then {value}")
            continue
        seen[key] = value
        if kind == "tmo":
            fence[h] = max(fence.get(h, -1), v)
        elif kind in ("prep", "commit") and v <= fence.get(h, -1):
            problem(f"replica {replica}: first {kind} at height {h} view {v} after a timeout at view {fence[h]}")


# --- file check ----------------------------------------------------------------------------

FILE_LABELS = ["open", "second", "restore", "round", "round", "round", "round", "round",
               "generations", "stale", "leftover", "damaged", "malformed"]


def check_files(binary, scratch, quiet=False):
    d = os.path.join(scratch, "files")
    if os.path.exists(d):
        shutil.rmtree(d)
    os.makedirs(d, mode=0o700)
    p = run([binary, "files", d], capture_output=True, text=True)
    shutil.rmtree(d, ignore_errors=True)
    lines = [l for l in p.stdout.split("\n") if l]
    labels = [l.split()[0] for l in lines]
    bad = [l for l in lines if l.split()[1] != "ok"]
    ok = p.returncode == 0 and labels == FILE_LABELS and not bad
    if not quiet:
        print(f"{'PASS' if ok else 'FAIL'} files: {len(lines) - len(bad)}/{len(FILE_LABELS)} checks (exit {p.returncode})")
        for l in bad:
            print("  " + l)
        if labels != FILE_LABELS:
            print("  output: " + " | ".join(lines))
    return ok


def check_all(binary, scenarios, scratch, quiet=False):
    files_ok = check_files(binary, scratch, quiet)
    passed = 0
    totals = dict(persists=0, points=0, outcomes=0, restarts=0, matched=0, sends=0, direct=0, exempt=0,
                  crashes=0)
    for name in scenarios:
        ok, stats = check_trace(binary, name, quiet)
        passed += ok
        for k in totals:
            totals[k] += stats[k]
    if not quiet:
        print(f"scenarios passing: {passed}/{len(scenarios)}; persists {totals['persists']}, "
              f"crash points {totals['points']} ({totals['outcomes']} outcomes), in-flight crashes "
              f"{totals['crashes']}, restarts matching Rust {totals['matched']}/{totals['restarts']}, "
              f"signed sends checked {totals['sends']} ({totals['direct']} own; {totals['exempt']} certificate "
              f"signatures exempt after recorded deletions)")
    return files_ok and passed == len(scenarios)


def mutant_package(name, where, edits, scratch):
    root = os.path.join(scratch, name)
    if os.path.exists(root):
        shutil.rmtree(root)
    lib = os.path.join(root, "lib")
    shutil.copytree(LIB, lib, ignore=shutil.ignore_patterns("target", "conformance", ".git"))
    toml = open(os.path.join(lib, "Kamotsu.toml")).read()
    toml = re.sub(r'path = "\.\./([A-Za-z0-9_\-]+)"',
                  lambda m: f'path = "{os.path.relpath(os.path.join(LIBS, m.group(1)), lib)}"', toml)
    open(os.path.join(lib, "Kamotsu.toml"), "w").write(toml)
    store = os.path.join(lib, "store")
    toml = open(os.path.join(store, "Kamotsu.toml")).read()
    toml = re.sub(r'path = "\.\./\.\./([A-Za-z0-9_\-]+)"',
                  lambda m: f'path = "{os.path.relpath(os.path.join(LIBS, m.group(1)), store)}"', toml)
    open(os.path.join(store, "Kamotsu.toml"), "w").write(toml)
    pkg = os.path.join(root, "driver")
    os.makedirs(os.path.join(pkg, "src"))
    shutil.copy(os.path.join(HERE, "src", "main.mkt"), os.path.join(pkg, "src", "main.mkt"))
    toml = open(os.path.join(HERE, "Kamotsu.toml")).read().replace('path = "../../store"', 'path = "../lib/store"').replace('path = "../.."', 'path = "../lib"')
    open(os.path.join(pkg, "Kamotsu.toml"), "w").write(toml)
    path = {"lib": os.path.join(store, "src", "signing_record.mkt"),
            "spec": os.path.join(store, "src", "signing_record.spec.mkt"),
            "driver": os.path.join(pkg, "src", "main.mkt")}[where]
    src = open(path).read()
    for old, new in edits:
        if src.count(old) != 1:
            raise SystemExit(f"mutant {name}: edit site found {src.count(old)} times: {old!r}")
        src = src.replace(old, new)
    open(path, "w").write(src)
    return pkg


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", action="append")
    ap.add_argument("--mutant", action="append")
    ap.add_argument("--no-mutants", action="store_true")
    ap.add_argument("--binary")
    args = ap.parse_args()
    scratch = os.environ.get("SIGNING_RECORD_SCRATCH", os.path.join(HERE, "target", "scratch"))
    os.makedirs(scratch, exist_ok=True)
    scenarios = args.scenario or C.SCENARIOS
    binary = args.binary or build(HERE)
    ok = check_all(binary, scenarios, scratch)
    if not ok:
        raise SystemExit(1)
    if args.no_mutants:
        return
    chosen = [m for m in MUTANTS if not args.mutant or m[0] in args.mutant]
    killed = 0
    for name, rule, where, edits in chosen:
        pkg = mutant_package(name, where, edits, os.path.join(scratch, "mutants"))
        survived = check_all(build(pkg), scenarios, scratch, quiet=True)
        killed += not survived
        print(f"mutant {name} [{rule}]: {'survives' if survived else 'fails as intended'}")
    print(f"mutation controls failing as intended: {killed}/{len(chosen)}")
    if killed != len(chosen):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
