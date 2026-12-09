#!/usr/bin/env python3
"""Differential replay of stock Rust round-driver traces through the Makoto round_machine.

The traces come from the stock Rust example `makoto_round_driver_traces` (the line format is
documented at the top of that file). Every honest replica's trace is replayed through one
round_machine: its starts and crashes, ticks, wire messages, execution outcomes, applied
blocks, authored payloads and bodies, at the trace's local times. The harness answers each
signing request at once with the simulator signature of the replica's key, as the Rust
recording signer does inside the call. After every event it compares, against the Rust
lines of that event:

- persist: every durable record, as the `record48` bytes (48-byte key, SHA-256 checksum);
- sig: every signature (kind, preimage and signature bytes);
- frame: every Vote, Qc, Timeout and Tc frame sent or broadcast, with its recipients;
- state: height, view, lock, high TC view, timeout view and awaiting (the `Z` line);
- tick: on a tick, whether a timeout was signed, and that the machine's last reported
  deadline was not later than a tick at which Rust signed one;
- commit: the sequence of committed heights (view, block, result);
- leader: the leader of every round of every height entered (the `L` lines).

The `W` deadline is reported, not checked: stock Rust also wakes for Status keep-alives,
probes, payload fetches and block sync, which the round machine leaves to its host.

Traces recorded with `--bls` (header `Y bls`) ran the world with production cryptography:
48-byte BLS-normal keys with proofs of possession, consensus-suite signatures, BLS aggregates
and the Iroha hash. They replay through `Scheme::Bls` with the roster `qc_wire::prepare_roster`
admits from the trace's keys and proofs, so every verification, aggregate, hash and certificate
encoding of the machine runs against Rust's bytes. The harness holds no secret key: each
signing request is answered with Rust's signature of that event after comparing the preimage,
and each answer is verified with Makoto's BLS under the replica's key (sigcheck). Every
other check is the same.

Every run also restarts the machine from the BLS records of `record_verdicts.txt`, written by
the stock Rust example `makoto_record_verdicts` (one record at tip + 1 per line, whose retained
Prepare or proposal signature does or does not verify), and requires Rust's verdict: a record
`SafetyRecord::decode` refuses (R1) halts the restarted machine, one it accepts resumes. The
harness reads records without verifying signatures, so the machine's own restart check
(restart.rs `record_matches_tip`, R4) is what decides.

Usage: compare.py --kamotsu K --traces DIR [--traces DIR2] [--self-test] [--show N]
"""

import argparse
import os
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
KINDS = ("prepare", "commit", "timeout", "proposal")
CHECKS = ("persist", "sig", "frame", "state", "tick", "commit", "leader")
NONE = 0xFFFFFFFFFFFFFFFF
RECORDS = HERE / "record_verdicts.txt"
# Chain and local parameters of a header, in the harness's order (none matters to a restart).
PARAMS = (1000, 5000, 4000, 1000, 16777216, 3600, 2000, 30000, 4, 8, 500, 5000, 200, 250, 1000)


def frame_tag(frame_hex):
    """The WireMessage variant of a Norito frame (the byte after the 40-byte header)."""
    return int(frame_hex[80:82], 16) if len(frame_hex) >= 82 else -1


class Trace:
    def __init__(self, path):
        self.path = path
        self.name = path.stem
        self.keys = {}
        self.key48 = {}
        self.pops = {}
        self.scheme = "sim"
        self.params = None
        self.epochs = {}
        self.leaders = defaultdict(dict)
        self.events = []
        cur = None
        for line in path.read_text().splitlines():
            t = line.split()
            if not t:
                continue
            tag = t[0]
            if tag == "T":
                self.scenario, self.seed = t[1], int(t[2])
                self.n, self.f, self.q = int(t[3]), int(t[4]), int(t[5])
                self.seat, self.machine = int(t[6]), int(t[7])
            elif tag == "I":
                self.instance, self.genesis, self.window = t[1], int(t[2]), int(t[3])
            elif tag == "Y":
                self.scheme = t[1]
            elif tag == "K":
                self.keys[int(t[1])] = t[2]
                self.key48[int(t[1])] = t[3]
                if len(t) > 4:
                    self.pops[int(t[1])] = t[4]
            elif tag == "P":
                params = dict(kv.split("=") for kv in t[2:])
                if self.params is not None and params != self.params:
                    raise SystemExit(f"{self.name}: parameters change within the trace")
                self.params = params
            elif tag == "H":
                self.epochs[int(t[1])] = (int(t[2]), t[3])
            elif tag == "L":
                self.leaders[int(t[1])][int(t[2])] = int(t[3])
            elif tag in "SEX":
                cur = {"t": t, "A": [], "G": [], "W": None, "Z": None, "ours": None}
                self.events.append(cur)
            elif tag == "A":
                cur["A"].append(t[1:])
            elif tag == "W":
                cur["W"] = t[1]
            elif tag == "G":
                cur["G"].append(t[1:])
            elif tag == "Z":
                cur["Z"] = t[1:]
        if len(set(self.epochs.values())) > 1:
            raise SystemExit(f"{self.name}: the epoch changes within the trace")
        if self.scheme not in ("sim", "bls"):
            raise SystemExit(f"{self.name}: unknown signature scheme {self.scheme}")
        if self.scheme == "bls" and (len(self.pops) != self.n
                                     or any(len(k) != 96 for k in self.keys.values())):
            raise SystemExit(f"{self.name}: a BLS trace needs every 48-byte key and its PoP")
        if self.scheme == "bls":
            self.name = f"{self.name}-bls"


class Stream:
    def __init__(self):
        self.data = bytearray()
        self.meta = []

    def op(self, code, meta, *words):
        self.data.append(code)
        for w in words:
            self.data += struct.pack("<Q", w)
        self.meta.append(meta)

    def raw(self, b):
        self.data += b

    def blob(self, b):
        self.data += struct.pack("<Q", len(b)) + b


def proposals(traces):
    """Every proposal frame of each scenario run, from all of its replicas' traces: the
    harness's block store learns committed headers (their skipped leaders) from them."""
    out = defaultdict(dict)
    for tr in traces:
        for ev in tr.events:
            t = ev["t"]
            if t[0] == "E" and t[2] == "msg" and frame_tag(t[6]) == 0:
                out[(tr.scenario, tr.seed, tr.scheme)].setdefault(t[6], None)
    return out


def flip_last(hexstr):
    """`hexstr` with the low bit of its last byte flipped."""
    b = bytearray(bytes.fromhex(hexstr))
    b[-1] ^= 1
    return b.hex()


def build(traces, corrupt_answer=None):
    """The command stream. `corrupt_answer` = (trace index, event index): flip the first
    signature answered in that event (the BLS self-test)."""
    s = Stream()
    frames_of = proposals(traces)
    for ti, tr in enumerate(traces):
        p = tr.params
        epoch, ctx = next(iter(tr.epochs.values()), (0, "00" * 32))
        if tr.scheme == "bls":
            s.op(14, (ti, None, "header"), tr.n, tr.seat, tr.genesis, tr.window, epoch)
            s.raw(bytes.fromhex(tr.instance) + bytes.fromhex(ctx))
            for seat in range(tr.n):
                s.raw(bytes.fromhex(tr.keys[seat]))
            for seat in range(tr.n):
                s.raw(bytes.fromhex(tr.pops[seat]))
        else:
            s.op(1, (ti, None, "header"), tr.n, tr.seat, tr.genesis, tr.window, epoch)
            s.raw(bytes.fromhex(tr.instance) + bytes.fromhex(ctx))
            for seat in range(tr.n):
                s.raw(bytes.fromhex(tr.keys[seat]))
        s.raw(bytes.fromhex(tr.key48[tr.seat]))
        for name in ("block_time", "payload_retry_interval", "e_max", "a_max", "max_block_bytes",
                     "epoch_length", "t_base", "t_max", "start_cap", "decay_after",
                     "rebroadcast_interval", "status_keepalive", "build_timeout", "fetch_retry",
                     "sync_retry"):
            s.raw(struct.pack("<Q", int(p[name])))
        for frame in frames_of[(tr.scenario, tr.seed, tr.scheme)]:
            s.op(13, (ti, None, "learn"))
            s.blob(bytes.fromhex(frame))
        builds = {}
        checked = set()
        for ei, ev in enumerate(tr.events):
            t = ev["t"]
            meta = (ti, ei, "event")
            for a in ev["A"]:
                if a[0] == "build":
                    builds[a[1]] = (int(a[2]), int(a[3]))
            if tr.scheme == "bls" and t[0] != "X":
                answers = [g for g in ev["G"] if g[0] in KINDS]
                for gi, g in enumerate(answers):
                    sig = g[2]
                    if gi == 0 and corrupt_answer == (ti, ei):
                        sig = flip_last(sig)
                    s.op(15, (ti, ei, "answer"))
                    s.blob(bytes.fromhex(g[1]))
                    s.raw(bytes.fromhex(sig))
            if t[0] == "S":
                s.op(2, meta, int(t[1]), int(t[2]))
                s.raw(bytes.fromhex(t[3]) + bytes.fromhex(t[4]))
                s.blob(bytes.fromhex(t[8]) if t[8] != "-" else b"")
            elif t[0] == "X":
                s.op(3, meta)
            elif t[2] == "tick":
                s.op(4, meta, int(t[1]))
            elif t[2] == "msg":
                seat = int(t[3]) if t[3] != "x" else 255
                s.op(5, meta, int(t[1]), seat)
                s.blob(bytes.fromhex(t[6]))
            elif t[2] == "exec":
                kind = {"valid": 0, "invalid": 1, "failed": 2, "cancelled": 3}[t[5]]
                s.op(6, meta, int(t[1]))
                s.raw(bytes.fromhex(t[3]) + struct.pack("<Q", kind))
                s.raw(bytes.fromhex(t[6]) if kind == 0 else bytes(32))
            elif t[2] == "applied":
                s.op(7, meta, int(t[1]), int(t[3]))
                s.raw(bytes.fromhex(t[4]))
            elif t[2] == "authored" and t[3] in builds:
                h, v = builds[t[3]]
                s.op(8, meta, int(t[1]), int(t[4]), v)
                s.raw(bytes.fromhex(t[5]))
            elif t[2] == "built" and t[3] in builds:
                h, v = builds[t[3]]
                s.op(9, meta, int(t[1]), h, v, int(t[4] != "-"))
            elif t[2] == "body":
                s.op(10, meta, int(t[1]), int(t[3]))
                s.raw(bytes.fromhex(t[4]))
            else:
                s.op(12, meta, int(t[1]))
            z = ev["Z"]
            if z and z[0] != "-" and z[5] == "0":
                h = int(z[0])
                if h not in checked and h in tr.leaders:
                    checked.add(h)
                    s.op(11, (ti, ei, ("leader", h)), len(tr.leaders[h]))
    return s


def build_harness(kamotsu):
    subprocess.run([kamotsu.resolve(), "--package", HERE, "build"], check=True,
                   stdout=subprocess.DEVNULL)


def run(traces, corrupt_answer=None):
    """Replay `traces`; attach the Makoto answer of every event. Returns the harness lines of
    the header, learn and answer commands (none is expected)."""
    stream = build(traces, corrupt_answer)
    proc = subprocess.run([HERE / "target/debug/round_machine_traces"], input=bytes(stream.data),
                          capture_output=True, check=False, env={**os.environ, "PATH": ""})
    if proc.returncode != 0:
        raise SystemExit(f"Makoto replay exited with {proc.returncode}: "
                         f"{proc.stderr.decode()[-2000:]}")
    blocks, cur = [], []
    for line in proc.stdout.decode().splitlines():
        if line == ".":
            blocks.append(cur)
            cur = []
        else:
            cur.append(line.split())
    if len(blocks) != len(stream.meta):
        raise SystemExit(f"{len(blocks)} answers for {len(stream.meta)} commands")
    setup = []
    for (ti, ei, what), block in zip(stream.meta, blocks, strict=True):
        if what == "event":
            ev = traces[ti].events[ei]
            ev["ours"] = {"A": [l[1:] for l in block if l[0] == "A"],
                          "G": [l[1:] for l in block if l[0] == "G"],
                          "C": [l[1:] for l in block if l[0] == "C"],
                          "V": [l[1] for l in block if l[0] == "V"],
                          "W": next((l[1] for l in block if l[0] == "W"), None),
                          "Z": next((l[1:] for l in block if l[0] == "Z"), None)}
        elif isinstance(what, tuple):
            ev = traces[ti].events[ei]
            ev.setdefault("leaders", []).append((what[1], block[0][1:] if block else None))
        elif block:
            setup.append((traces[ti].name, what, block))
    return setup


def harness_blocks(stream):
    """Run the harness on `stream`; one list of output lines per command."""
    proc = subprocess.run([HERE / "target/debug/round_machine_traces"], input=bytes(stream.data),
                          capture_output=True, check=False, env={**os.environ, "PATH": ""})
    if proc.returncode != 0:
        raise SystemExit(f"Makoto harness exited with {proc.returncode}: "
                         f"{proc.stderr.decode()[-2000:]}")
    blocks, cur = [], []
    for line in proc.stdout.decode().splitlines():
        if line == ".":
            blocks.append(cur)
            cur = []
        else:
            cur.append(line.split())
    if len(blocks) != len(stream.meta):
        raise SystemExit(f"{len(blocks)} answers for {len(stream.meta)} commands")
    return blocks


def record_verdicts(path=RECORDS, invert=None):
    """Restart the machine from every record of `path` (tip = genesis = height - 1) and
    compare halting with Rust's decode verdict. `invert` names a record whose expected
    verdict is reversed (the self-test). Returns (lines, failures)."""
    fields, cases = {}, []
    for line in path.read_text().splitlines():
        t = line.split()
        if not t or t[0].startswith("#"):
            continue
        if t[0] == "record":
            cases.append((t[1], (t[2] == "decode=ok") != (t[1] == invert), bytes.fromhex(t[4])))
        else:
            fields[t[0]] = t[1:]
    instance = bytes.fromhex(fields["instance"][0])
    epoch, context = int(fields["epoch"][0]), bytes.fromhex(fields["epoch"][1])
    own, height = int(fields["own"][0]), int(fields["own"][2])
    keys, pops = bytes.fromhex(fields["keys"][0]), bytes.fromhex(fields["pops"][0])
    n = len(keys) // 48
    s = Stream()
    for name, _, record in cases:
        s.op(14, (name, "header"), n, own, height - 1, 128, epoch)
        s.raw(instance + context + keys + pops + keys[own * 48:(own + 1) * 48])
        for value in PARAMS:
            s.raw(struct.pack("<Q", value))
        s.op(2, (name, "restart"), 0, height - 1)
        s.raw(bytes(64))
        s.blob(record)
    lines, failures = [], []
    for (name, what), block in zip(s.meta, harness_blocks(s), strict=True):
        accepted = next(a for c, a, _ in cases if c == name)
        if what == "header":
            if block:
                failures.append(f"{name}: header output {block[:2]}")
            continue
        unread = any(l[:2] == ["A", "badrecord"] for l in block)
        z = next((l for l in block if l[0] == "Z"), [])
        halted = "halted" in z
        verdict = "unread" if unread else "halted" if halted else "resumed"
        lines.append(f"{name}: Rust {'accepts' if accepted else 'refuses'}, Makoto {verdict}")
        if unread or halted == accepted:
            failures.append(lines[-1])
    return lines, failures


def frames(actions):
    out = []
    for a in actions:
        if a[0] in ("send", "bcast") and frame_tag(a[2]) in (1, 2, 3, 4):
            seats = ",".join(sorted(a[1].split(","), key=lambda x: (len(x), x)))
            out.append((a[0], seats, a[2]))
    return out


def expected(ev):
    """The Rust side of one event in the compared shape."""
    a, g = ev["A"], ev["G"]
    return {
        "persist": [x[3] for x in a if x[0] == "persist"],
        "sig": [tuple(x[:3]) for x in g if x[0] in KINDS],
        "frame": frames(a),
        "commit": [tuple(x[1:5]) for x in a if x[0] == "commit"],
        "state": ev["Z"][:6] if ev["Z"] else None,
    }


def ours(ev):
    o = ev["ours"]
    return {
        "persist": [x[1] for x in o["A"] if x[0] == "persist"],
        "sig": [tuple(x[:3]) for x in o["G"]],
        "frame": frames(o["A"]),
        "commit": [tuple(x[1:5]) for x in o["A"] if x[0] == "commit"],
        "state": o["Z"][:6] if o["Z"] else None,
    }


def compare(traces, corrupt=None):
    """Failures as (trace, event index, check, detail); `corrupt(trace, ei, exp)` may edit
    the expectation of an event before it is compared (the self-test)."""
    failures = []
    stats = defaultdict(Counter)
    for tr in traces:
        st = stats[tr.name]
        rust_commits, our_commits = [], []
        last_w = None
        for ei, ev in enumerate(tr.events):
            if ev["ours"] is None:
                failures.append((tr.name, ei, "replay", "no answer"))
                continue
            exp, got = expected(ev), ours(ev)
            if corrupt:
                corrupt(tr, ei, exp)
            st["events"] += 1
            rust_commits.extend((ei, c) for c in exp["commit"])
            our_commits.extend((ei, c) for c in got["commit"])
            for check in ("persist", "sig", "frame"):
                st[check] += len(exp[check])
                if exp[check] != got[check]:
                    failures.append((tr.name, ei, check, (exp[check], got[check])))
            # Custody rules (round_guard): every transition and request of the replayed
            # machine is allowed, and every mutation of it is refused.
            for kind, verdict, tried, refused in ev["ours"].get("C", []):
                st[f"guard {kind}"] += 1
                if verdict == "allowed-retained":
                    st["guard retained"] += 1
                st[f"guard {kind} mutants"] += int(tried)
                st[f"guard {kind} refused"] += int(refused)
                if verdict not in ("allowed", "allowed-retained") or tried != refused:
                    failures.append((tr.name, ei, "guard", (kind, verdict, tried, refused)))
            flags = [x[0] for x in ev["ours"]["A"] if x[0] in ("overflow", "noheader", "badrecord")]
            if flags:
                failures.append((tr.name, ei, "harness", flags))
            # BLS: every signature the machine was answered with verifies under its key.
            verdicts = ev["ours"].get("V", [])
            st["sigcheck"] += len(verdicts)
            if any(v != "ok" for v in verdicts):
                failures.append((tr.name, ei, "sigcheck", verdicts))
            if exp["state"] is not None:
                st["state"] += 1
                extra = ev["ours"]["Z"][6:] if ev["ours"]["Z"] else []
                if exp["state"] != got["state"] or extra:
                    failures.append((tr.name, ei, "state", (exp["state"], ev["ours"]["Z"])))
            t = ev["t"]
            if t[0] == "E" and t[2] == "msg" and (t[4] == "bad" or t[5] != "-"):
                st["adversarial"] += 1
            if t[0] == "E" and t[2] == "tick":
                st["tick"] += 1
                rust_t = any(x[0] == "timeout" for x in exp["sig"])
                our_t = any(x[0] == "timeout" for x in got["sig"])
                if rust_t != our_t:
                    failures.append((tr.name, ei, "tick", (rust_t, our_t)))
                # The machine's own wakeup must not be later than a Rust timeout tick.
                if rust_t and (last_w in (None, "-") or int(last_w) > int(t[1])):
                    failures.append((tr.name, ei, "tick", ("deadline", last_w, t[1])))
            w_rust, w_ours = ev["W"], ev["ours"]["W"]
            if w_ours is not None:
                last_w = w_ours
            if w_rust is not None and w_ours is not None:
                if w_rust == w_ours:
                    st["deadline equal"] += 1
                elif w_rust == "-" or (w_ours != "-" and int(w_ours) < int(w_rust)):
                    st["deadline earlier"] += 1
                else:
                    st["deadline later"] += 1
            for h, seats in ev.get("leaders", []):
                st["leader"] += 1
                want = [str(tr.leaders[h][v]) for v in sorted(tr.leaders[h])]
                if seats is None or seats[0] != str(h) or seats[1:] != want:
                    failures.append((tr.name, ei, "leader", (h, want, seats)))
        # Rust holds CommitBlock until the body is stored (round.rs flush_pending_apply); the
        # machine reports the commit when it decides, so commits compare as a sequence.
        st["commit"] += len(rust_commits)
        for i in range(max(len(rust_commits), len(our_commits))):
            r = rust_commits[i] if i < len(rust_commits) else (None, None)
            o = our_commits[i] if i < len(our_commits) else (None, None)
            if r[1] != o[1]:
                failures.append((tr.name, r[0] if r[0] is not None else o[0], "commit",
                                 ([r[1]], [o[1]])))
                break
    return failures, stats


def describe(f, traces):
    name, ei, check, detail = f
    tr = next(t for t in traces if t.name == name)
    ev = tr.events[ei]
    head = " ".join(ev["t"][:4])[:120]
    if check in ("persist", "sig", "frame", "commit") and isinstance(detail, tuple):
        exp, got = detail
        lines = [f"{name} event {ei} ({head}): {check}: Rust {len(exp)}, Makoto {len(got)}"]
        for i in range(max(len(exp), len(got))):
            e = exp[i] if i < len(exp) else None
            g = got[i] if i < len(got) else None
            if e != g:
                lines.append(f"    #{i} Rust   {str(e)[:300]}")
                lines.append(f"    #{i} Makoto {str(g)[:300]}")
        return "\n".join(lines)
    return f"{name} event {ei} ({head}): {check}: {str(detail)[:600]}"


def self_test(traces):
    """Corrupt one expectation of each kind; every corruption must be caught."""
    base, _ = compare(traces)
    base_count = Counter(f[2] for f in base)

    def first(pred):
        for tr in traces:
            for ei, ev in enumerate(tr.events):
                if ev["ours"] is not None and pred(tr, ev):
                    return tr.name, ei
        return None

    def flip(hexstr):
        return ("1" if hexstr[-1] != "1" else "2") + hexstr[1:]

    cases = {
        "persist": (lambda tr, ev: expected(ev)["persist"],
                    lambda exp: exp["persist"].__setitem__(0, flip(exp["persist"][0]))),
        "sig": (lambda tr, ev: expected(ev)["sig"],
                lambda exp: exp["sig"].__setitem__(
                    0, (exp["sig"][0][0], exp["sig"][0][1], flip(exp["sig"][0][2])))),
        "frame": (lambda tr, ev: expected(ev)["frame"],
                  lambda exp: exp["frame"].__setitem__(
                      0, (exp["frame"][0][0], exp["frame"][0][1] + ",9", exp["frame"][0][2]))),
        "state": (lambda tr, ev: expected(ev)["state"] and expected(ev)["state"][0] != "-",
                  lambda exp: exp["state"].__setitem__(1, str(int(exp["state"][1]) + 1))),
        "tick": (lambda tr, ev: ev["t"][0] == "E" and ev["t"][2] == "tick"
                 and any(x[0] == "timeout" for x in expected(ev)["sig"]),
                 lambda exp: exp["sig"].clear()),
    }
    ok = True
    for check, (pred, edit) in cases.items():
        where = first(pred)
        if where is None:
            print(f"self-test {check}: no expectation of this kind to corrupt")
            ok = False
            continue

        def corrupt(tr, ei, exp, where=where, edit=edit):
            if (tr.name, ei) == where:
                edit(exp)

        failures, _ = compare(traces, corrupt)
        count = Counter(f[2] for f in failures)
        caught = count[check] > base_count[check]
        print(f"self-test {check}: corrupted {where[0]} event {where[1]}: "
              f"{'caught' if caught else 'NOT caught'}")
        ok &= caught
    # BLS: replay the first BLS trace that signs with one Rust signature flipped in the
    # machine's input. Makoto's own verification must reject it and the replay must diverge.
    bls = [(ti, tr) for ti, tr in enumerate(traces) if tr.scheme == "bls"]
    where = next(((ti, ei) for ti, tr in bls for ei, ev in enumerate(tr.events)
                  if ev["t"][0] != "X" and any(g[0] in KINDS for g in ev["G"])), None)
    if bls and where is None:
        print("self-test sigcheck: no BLS signature to corrupt")
        ok = False
    elif where is not None:
        ti, ei = where
        one = [Trace(traces[ti].path)]
        run(one, (0, ei))
        failures, _ = compare(one)
        count = Counter(f[2] for f in failures)
        caught = count["sigcheck"] > 0 and count["sig"] > 0
        print(f"self-test sigcheck: flipped Rust's signature answered in {one[0].name} event "
              f"{ei}: {'caught' if caught else 'NOT caught'} ({dict(count)})")
        ok &= caught
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--traces", type=Path, required=True, action="append")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--show", type=int, default=3)
    args = parser.parse_args()
    files = sorted(p for d in args.traces for p in d.glob("*.trace"))
    if not files:
        raise SystemExit("no traces")
    traces = [Trace(p) for p in files]
    build_harness(args.kamotsu)
    setup = run(traces)
    failures, stats = compare(traces)
    failures.extend((name, 0, "harness", f"output on a {what} command: {block[:4]}")
                    for name, what, block in setup)
    by_trace = defaultdict(list)
    for f in failures:
        by_trace[f[0]].append(f)
    groups = defaultdict(list)
    for tr in traces:
        groups[(tr.scenario, tr.seed, tr.scheme)].append(tr)
    for (scenario, seed, scheme), trs in sorted(groups.items()):
        total = Counter()
        bad = Counter()
        for tr in trs:
            total.update(stats[tr.name])
            bad.update(f[2] for f in by_trace.get(tr.name, []))
        checks = " ".join(f"{c}={total[c]}" + (f"(!{bad[c]})" if bad[c] else "")
                          for c in CHECKS)
        dl = (f"deadline equal/earlier/later={total['deadline equal']}/"
              f"{total['deadline earlier']}/{total['deadline later']}")
        dl += f"; adversarial messages={total['adversarial']}"
        dl += (f"; guard records={total['guard successor']} "
               f"(mutants refused {total['guard successor refused']}/"
               f"{total['guard successor mutants']}) requests={total['guard cover']} "
               f"(retained {total['guard retained']}; mutants refused "
               f"{total['guard cover refused']}/{total['guard cover mutants']})"
               + (f"(!{bad['guard']})" if bad['guard'] else ""))
        if scheme == "bls":
            dl += f"; sigcheck={total['sigcheck']}" + (f"(!{bad['sigcheck']})"
                                                       if bad['sigcheck'] else "")
        verdict = "ok" if not any(bad.values()) else "DIVERGED"
        label = f"{scenario} seed {seed}" + (" bls" if scheme == "bls" else "")
        print(f"{label}: {len(trs)} replicas, {total['events']} events: "
              f"{checks}; {dl}: {verdict}")
    for name in sorted(by_trace):
        fs = by_trace[name]
        print(f"--- {name}: {len(fs)} divergences ({dict(Counter(f[2] for f in fs))})")
        for f in fs[:args.show]:
            print(describe(f, traces))
    status = 0 if not failures else 1
    if RECORDS.exists():
        lines, bad = record_verdicts()
        print(f"record verdicts: {len(lines) - len(bad)} of {len(lines)} restarts agree with Rust")
        for line in lines:
            print(f"{'---' if line in bad else '   '} record {line}")
        for line in bad:
            if line not in lines:
                print(f"--- record {line}")
        status |= 4 if bad else 0
        if args.self_test:
            for verdict in ("accepts", "refuses"):
                name = next((l.split(":")[0] for l in lines if f"Rust {verdict}" in l), None)
                if name is None:
                    continue
                _, caught = record_verdicts(invert=name)
                print(f"self-test record: reversed Rust's verdict on {name}: "
                      f"{'caught' if caught else 'NOT caught'}")
                status |= 0 if caught else 2
    if args.self_test:
        status |= 0 if self_test(traces) else 2
    sys.exit(status)


if __name__ == "__main__":
    main()
