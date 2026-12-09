"""Replay stock Rust Core traces through the Makoto round_core reducer and require the same
safety decisions, the same safety state and the same persisted safety fields.

The traces come from `makoto_round_core_traces` (reference.rs here): unmodified `Core`s in
the Rust simulator, one trace per honest replica, one line per handled event with the state
before and after, the actions and every signature the core produced.

For each event the driver derives reducer calls from Rust facts only:
- verified inputs carried by the event: a wire PrepareQC (`prepare_qc`), the PrepareQC carried
  by a timeout vote, a wire TC (`enter_tc`, after Rust's cheap rejection of a TC not above the
  held one); a forged or downgraded certificate (the trace's verdict) is never an input, and a
  committed height awaiting its apply takes none;
- certificates the core formed, replayed from its buffers or took from a Status (subject to
  per-peer verification budgets), read from its state after the event (the lock and the
  highest TC) and from its Commit (a Commit is always on the core's lock); these calls are
  idempotent;
- each signature the core produced, in order: `prepare` with the held proposal's TC
  justification, `try_commit`, `time_out(w)`; at a restart `restore` and, for the recorded
  timeout, `restore_timeout`;
- probes on a copy of the round: `prepare` for each proposal of the current height as it
  arrives and when its block executes (with its executed result, or a result of its own if
  the core never executed it), and `try_commit` after each certificate or vote, each with
  `eligible = true`.

Checked per event: the reducer signs exactly the votes the core signed (kind, view, value,
timeout hq); every record the core persisted has the reducer's safety fields (height, Prepare
reservation, lock, timeout view and hq, TC view); after the event the reducer's height, view,
lock and TC view are the core's. Probes of a stale view, of a block already prepared at
that view, or of another block than the one prepared at that view must be refused; other
probes the reducer would sign while the core withheld (eligibility, a missing body, a value
signed again after a restart) are counted by case. Over a whole trace, including restarts,
each (kind, height, view) is signed with one value only.

Usage: compare.py --kamotsu K --traces DIR [--flip N]
`--flip N` changes the value of the N-th core signature (a control that must fail)."""
import argparse
import os
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent


class Ids:
    def __init__(self):
        self.ids = {}

    def __call__(self, hexhash):
        if hexhash not in self.ids:
            self.ids[hexhash] = len(self.ids) + 1
        return self.ids[hexhash]


def value(text, ids):
    if text == "-":
        return None
    view, block, outcome = text.split(":")
    return (int(view), ids(block), ids(outcome))


def tc_of(text, ids):
    if text == "-":
        return None
    view, high = text.split("/", 1)
    return (int(view), value(high, ids))


def state(text, ids):
    if text.strip() == "-":
        return None
    h, v, lock, tc, _stage, abstaining, awaiting = text.split()
    return {"h": int(h), "v": int(v), "lock": value(lock, ids), "tc": tc_of(tc, ids),
            "abstaining": abstaining == "1", "awaiting": awaiting == "1"}


def record(tokens, ids):
    height, prepare, _psig, timeout, lock, tc = tokens[:6]
    if timeout == "-":
        tmo = None
    else:
        tview, high = timeout.split("/", 1)
        hv = value(high, ids)
        tmo = (int(tview), hv[0] if hv else None)
    tcv = tc_of(tc, ids)
    return (int(height), value(prepare, ids), value(lock, ids), tmo, tcv[0] if tcv else None)


def signatures(text, ids):
    out = []
    for item in [x.strip() for x in text.split(" ; ") if x.strip()]:
        f = item.split()
        if f[0] in ("prepare", "commit"):
            out.append((f[0], int(f[1]), value(f[2], ids)))
        elif f[0] == "timeout":
            out.append(("timeout", int(f[1]), (int(f[2]), None if f[3] == "-" else int(f[3]))))
    return out


def outputs(text, ids):
    persists = []
    for item in [x.strip() for x in text.split(" ; ") if x.strip()]:
        f = item.split()
        if f[0] == "persist":
            persists.append(record(f[1:], ids))
    return persists


def words(*xs):
    return struct.pack(f"<{len(xs)}Q", *xs)


def enc_value(v):
    return (0, 0, 0) if v is None else v


class Calls:
    """The command stream and what each answer is checked against."""

    def __init__(self):
        self.data = bytearray()
        self.meta = []

    def add(self, meta, *ws):
        self.data += words(*ws)
        self.meta.append(meta)

    def start(self, meta, h):
        self.add(meta, 1, h)

    def restore(self, meta, rec, view):
        h, prep, lock, tmo, tc = rec
        self.add(meta, 2, h, int(prep is not None), *enc_value(prep), int(lock is not None),
                 *enc_value(lock), int(tmo is not None), tmo[0] if tmo else 0,
                 int(bool(tmo) and tmo[1] is not None), (tmo[1] or 0) if tmo else 0,
                 int(tc is not None), tc or 0, view)

    def prepare(self, meta, probe, p, justify, eligible):
        has_tc, tc_height, tc_view, has_high, high = justify
        self.add(meta, 3, int(probe), *p, int(has_tc), tc_height, tc_view, 1, int(has_high),
                 *enc_value(high), int(eligible))

    def prepare_qc(self, meta, qc, eligible):
        self.add(meta, 4, *qc, int(eligible))

    def try_commit(self, meta, probe, eligible):
        self.add(meta, 5, int(probe), int(eligible))

    def time_out(self, meta, w):
        self.add(meta, 6, w)

    def enter_tc(self, meta, tc):
        view, high = tc
        if high is not None and high[0] > view:
            return
        self.add(meta, 7, view, int(high is not None), *enc_value(high))

    def restore_timeout(self, meta):
        self.add(meta, 8)


def parse_answer(line):
    out, rec, st, srec = [x.strip() for x in line.split("|")]
    sign, persist, entered, vote, thq = out.split()
    def val(t):
        return None if t == "-" else tuple(int(x) for x in t.split(":"))
    def rec_of(t):
        h, prep, lock, tmo, tc = t.split()
        if tmo == "-":
            tm = None
        else:
            a, b = tmo.split("/")
            tm = (int(a), None if b == "-" else int(b))
        return (int(h), val(prep), val(lock), tm, None if tc == "-" else int(tc))
    h, v, lock, flags, fence = st.split()
    return {
        "sign": sign, "persist": persist == "1", "vote": val(vote),
        "thq": None if thq == "-" else int(thq), "record": rec_of(rec),
        "h": int(h), "v": int(v), "lock": val(lock), "state_record": rec_of(srec),
    }


def justify_for(h, v, block, props, tc_after):
    if v == 0:
        return (False, 0, 0, False, None)
    for bh, tc in props.get((h, v), []):
        if bh == block and tc is not None:
            return (True, h, tc[0], tc[1] is not None, tc[1])
    if tc_after is not None and tc_after[0] == v - 1:
        return (True, h, tc_after[0], tc_after[1] is not None, tc_after[1])
    return (False, 0, 0, False, None)


def build(trace_files, flip):
    calls = Calls()
    events = []  # per event: Rust facts to compare
    counters = Counter()
    sig_index = 0
    for path in trace_files:
        ids = Ids()
        lines = path.read_text().splitlines()
        header = lines[0].split()
        name = f"{header[1]}-{header[2]}-m{header[4]}"
        props = defaultdict(list)
        results = {}
        prepared = {}
        restarted = {}
        cur = None
        for number, line in enumerate(lines[1:], start=2):
            if line == "X":
                continue
            kind = line[0]
            fields = [x.strip() for x in line[2:].split("|")]
            if kind == "S":
                _now, restored, after_t, outs, sigs_t = fields
                event_t, before = "start", None
            else:
                _now, event_t, before_t, after_t, outs, sigs_t = fields
                before = state(before_t, ids)
            after = state(after_t, ids)
            sigs = signatures(sigs_t, ids)
            flipped = []
            for s in sigs:
                if flip is not None and sig_index == flip:
                    k, h, val = s
                    val = (val[0] + 1, val[1]) if k == "timeout" else (val[0], val[1] + 7777, val[2])
                    s = (k, h, val)
                    counters["flipped"] += 1
                sig_index += 1
                flipped.append(s)
            sigs = flipped
            for k, h, val in sigs:
                if k == "prepare":
                    prepared[(h, val[0])] = val
                    restarted[(h, val[0])] = False
            if kind == "S":
                for key in restarted:
                    restarted[key] = True
            persists = outputs(outs, ids)
            ev = {"trace": name, "line": number, "text": line[:300], "sigs": sigs,
                  "persists": persists, "after": after, "answers": [], "restart": None}
            index = len(events)
            events.append(ev)
            meta = lambda what, probe=False: (index, what, probe)
            if after is None:
                cur = None
                continue
            if kind == "S":
                rec_t = restored.split()
                rec = record(rec_t, ids) if restored != "-" else None
                ev["restart"] = rec
                if rec is not None and rec[0] == after["h"]:
                    calls.restore(meta("restore"), rec, after["v"])
                else:
                    calls.start(meta("start"), after["h"])
                cur = after["h"]
                for k, h, val in sigs:
                    if h != cur:
                        continue
                    if k == "timeout":
                        calls.restore_timeout(meta("sig"))
                    elif k == "prepare":
                        j = justify_for(h, val[0], val[1], props, after["tc"])
                        calls.prepare(meta("sig"), False, val, j, True)
                    elif k == "commit":
                        calls.try_commit(meta("sig"), False, True)
                continue
            if cur is None or before is None:
                continue
            # Facts carried by the event.
            f = event_t.split()
            # The caller verifies certificates (qc_wire); a forged or downgraded one is never
            # a reducer input. The trace marks each carried certificate set ok, bad or ?.
            verified = f[-1] == "ok"
            if f[0] in ("qc", "tc", "tmo", "status", "prop") and f[-1] in ("bad", "?"):
                counters["unverified_inputs"] += 1
            commit_values = {val for k, h, val in sigs if k == "commit" and h == cur}
            if f[0] == "prop" and (f[4] == "-" or verified):
                h, v, bh = int(f[1]), int(f[2]), ids(f[3])
                props[(h, v)].append((bh, tc_of(f[4], ids)))
            elif f[0] == "exec" and len(f) == 3 and f[2] not in ("invalid", "failed", "cancelled"):
                results[ids(f[1])] = ids(f[2])
            # A committed height awaiting its apply ignores round messages (on_qc, on_tc). A
            # Status's certificates pass per-peer verification budgets first, so they enter
            # only through the state after the event.
            if before["awaiting"] or not verified:
                pass
            elif f[0] == "qc" and f[1] == "prepare" and int(f[2]) == cur:
                qc = value(f[3], ids)
                counters["qc after own prepare" if (cur, qc[0]) in prepared
                         else "qc before own prepare"] += 1
                calls.prepare_qc(meta("input"), qc, qc in commit_values)
            elif f[0] == "tmo" and int(f[1]) == cur and f[3] != "-":
                qc = value(f[3], ids)
                calls.prepare_qc(meta("input"), qc, qc in commit_values)
            elif f[0] == "tc" and int(f[1]) == cur:
                tc = tc_of(f[2], ids)
                held = before["tc"]
                if held is None or tc[0] > held[0]:
                    calls.enter_tc(meta("input"), tc)
                    counters["tc with high_pqc" if tc[1] else "tc without high_pqc"] += 1
            # Signatures, in order, at the current height; then the next height, if any.
            heights = [cur] + ([after["h"]] if after["h"] != cur else [])
            for at in heights:
                if at != cur:
                    calls.start(meta("start"), at)
                    cur = at
                same = after["h"] == at
                lock_after = after["lock"] if same else None
                tc_after = after["tc"] if same else None
                for k, h, val in sigs:
                    if h != at:
                        continue
                    if k == "timeout":
                        calls.time_out(meta("sig"), val[0])
                        counters["timeout after own prepare" if (h, val[0]) in prepared
                                 else "timeout without own prepare"] += 1
                    elif k == "prepare":
                        if tc_after is not None and tc_after[0] == val[0] - 1:
                            calls.enter_tc(meta("derived"), tc_after)
                        if lock_after is not None and lock_after[0] < val[0]:
                            calls.prepare_qc(meta("derived"), lock_after, False)
                        j = justify_for(h, val[0], val[1], props, tc_after)
                        calls.prepare(meta("sig"), False, val, j, True)
                    elif k == "commit":
                        # The core commits only on its lock: it held this PrepareQC.
                        calls.prepare_qc(meta("derived"), val, False)
                        calls.try_commit(meta("sig"), False, True)
                if same:
                    if lock_after is not None:
                        calls.prepare_qc(meta("derived"), lock_after, False)
                    if tc_after is not None and (before["tc"] != tc_after or before["h"] != at):
                        calls.enter_tc(meta("derived"), tc_after)
            # Probes: every proposal of this height with a known result, and a Commit.
            if f[0] in ("prop", "exec") and after["h"] == cur:
                if f[0] == "prop":
                    probe_h, probe_v, probe_bh = int(f[1]), int(f[2]), ids(f[3])
                    targets = [((probe_h, probe_v), [(probe_bh, tc_of(f[4], ids))])]
                else:
                    probe_bh = ids(f[1])
                    targets = [(key, [e for e in entries if e[0] == probe_bh])
                               for key, entries in props.items()]
                for (h, v), entries in targets:
                    if h != cur or (f[0] == "prop" and f[-1] in ("bad", "?")):
                        continue
                    for bh, tc in dict(entries).items():
                        if True:
                            # An unexecuted block gets a result of its own: the reducer's
                            # refusals of other views and other blocks do not depend on it.
                            executed = bh in results
                            p = (v, bh, results[bh] if executed else ids(f"unexecuted {bh}"))
                            j = justify_for(h, v, bh, {(h, v): [(bh, tc)]}, None)
                            mine = prepared.get((h, v))
                            if v < after["v"]:
                                case = "stale view"
                            elif v > after["v"]:
                                case = "future view"
                            elif mine == p and restarted.get((h, v)):
                                case = "same value after a restart"
                            elif mine is not None and mine[1] == bh:
                                case = "duplicate"
                            elif mine is not None:
                                case = "conflicting"
                            else:
                                case = "unsigned current view"
                            if not executed:
                                case += ", unexecuted"
                            if j[3] and j[4][1] != bh:
                                case += ", TC high_pqc of another block (SR10)"
                            elif j[3]:
                                case += ", TC with high_pqc"
                            elif v > 0:
                                case += ", TC without high_pqc"
                            calls.prepare((index, case, True), True, p, j, True)
            if f[0] in ("qc", "vote", "tmo", "status") and after["h"] == cur:
                calls.try_commit(meta("probe", True), True, True)
    return calls, events, counters


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--traces", type=Path, required=True)
    parser.add_argument("--flip", type=int)
    parser.add_argument("--show", type=int, default=5)
    args = parser.parse_args()
    files = sorted(args.traces.glob("*.trace"))
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True,
                   stdout=subprocess.DEVNULL)
    calls, events, counters = build(files, args.flip)
    proc = subprocess.run([HERE / "target/debug/round_core_traces"], input=bytes(calls.data),
                          capture_output=True, check=False, env={**os.environ, "PATH": ""})
    if proc.returncode != 0:
        raise SystemExit(f"Makoto replay exited with {proc.returncode}: {proc.stderr.decode()[-2000:]}")
    answers = proc.stdout.decode().splitlines()
    if len(answers) != len(calls.meta):
        raise SystemExit(f"{len(answers)} answers for {len(calls.meta)} calls")
    for (index, what, probe), line in zip(calls.meta, answers, strict=True):
        events[index]["answers"].append((what, probe, parse_answer(line)))
    failures = []
    signed = defaultdict(set)
    held = {}
    cases = Counter()
    for ev in events:
        if ev["text"].startswith("S"):
            # O2: a signature whose record never became durable never left the node, so a
            # restart forgets what the restored record does not cover.
            rec = ev["restart"]
            for key in [k for k in signed if k[0] == ev["trace"]]:
                _, _, kind, h, v = key
                covered = rec is not None and rec[0] > h or rec is not None and rec[0] == h and (
                    (kind == "prepare" and rec[1] is not None and rec[1][0] == v)
                    or (kind == "commit" and rec[2] is not None and rec[2][0] == v)
                    or (kind == "timeout" and rec[3] is not None and rec[3][0] == v))
                if not covered:
                    del signed[key]
        rust = Counter()
        for k, h, val in ev["sigs"]:
            rust[(k, h, val)] += 1
            signed[(ev["trace"], "rust", k, h, val[0])].add(val)
        ours = Counter()
        # A record the core writes without a reducer step (a leader's proposal, a stored
        # signature) keeps the safety fields the reducer already holds.
        records = [held[ev["trace"]]] if ev["trace"] in held else []
        last = None
        unsafe = []
        for what, probe, a in ev["answers"]:
            if probe:
                if a["sign"] != "N":
                    counters["probe_permitted_core_withheld"] += 1
                    if what.startswith(("stale view", "duplicate", "conflicting")):
                        unsafe.append(f"probe ({what}) would sign {a['vote']}")
                else:
                    counters["probe_both_refuse"] += 1
                cases[(what, a["sign"] != "N")] += 1
                continue
            last = a
            records.append(a["record"])
            records.append(a["state_record"])
            held[ev["trace"]] = a["state_record"]
            if a["sign"] == "N":
                continue
            h = a["record"][0]
            if a["sign"] == "T":
                key = ("timeout", h, (a["vote"][0], a["thq"]))
            else:
                key = ("prepare" if a["sign"] == "P" else "commit", h, a["vote"])
            ours[key] += 1
            signed[(ev["trace"], "ours", key[0], h, key[2][0])].add(key[2])
        problems = list(unsafe)
        if ours != rust:
            problems.append(f"signatures: Rust {sorted(rust.items())} Makoto {sorted(ours.items())}")
        for rec in ev["persists"]:
            if rec not in records:
                problems.append(f"persisted {rec} not among Makoto records {records[-1:] }")
        after = ev["after"]
        if last is not None and after is not None and last["h"] == after["h"]:
            tc = after["tc"][0] if after["tc"] else None
            if (last["v"], last["lock"], last["state_record"][4]) != (after["v"], after["lock"], tc):
                problems.append(f"state after: Rust {after} Makoto v={last['v']} "
                                f"lock={last['lock']} tc={last['state_record'][4]}")
        counters["events"] += 1
        counters["signatures"] += sum(rust.values())
        counters["persists"] += len(ev["persists"])
        if problems:
            failures.append((ev, problems))
    for (trace, who, k, h, v), values in signed.items():
        if len(values) > 1:
            failures.append(({"trace": trace, "line": 0, "text": f"{who} {k} h={h} v={v}"},
                             [f"two values signed: {sorted(values)}"]))
    traces = len(files)
    kinds = Counter(k for ev in events for k, _, _ in ev["sigs"])
    print(f"{traces} traces, {counters['events']} events, {len(calls.meta)} reducer calls; "
          f"core signatures {dict(kinds)}, {counters['persists']} persisted records; "
          f"probes: {counters['probe_both_refuse']} refused by both, "
          f"{counters['probe_permitted_core_withheld']} permitted by the reducer and withheld "
          f"by the core; {counters['unverified_inputs']} forged or unverifiable certificate "
          f"inputs withheld from the reducer")
    print("inputs: " + ", ".join(f"{counters[k]} {k}" for k in (
        "qc before own prepare", "qc after own prepare", "tc with high_pqc",
        "tc without high_pqc", "timeout without own prepare", "timeout after own prepare")))
    restarts = [ev for ev in events if ev["text"].startswith("S")]
    resumed = [ev for ev in restarts if ev["restart"] and ev["after"]
               and ev["restart"][0] == ev["after"]["h"]]
    print(f"restarts: {len(restarts)}, {len(resumed)} resuming a recorded height, "
          f"{sum(len(ev['sigs']) for ev in restarts)} signatures re-signed at restart")
    for (case, permitted), count in sorted(cases.items()):
        if case != "probe":
            print(f"  probe {case}: {count} {'permitted (core withheld)' if permitted else 'refused by both'}")
    if failures:
        for ev, problems in failures[: args.show]:
            print(f"MISMATCH {ev['trace']} line {ev['line']}: {ev['text']}")
            for p in problems:
                print(f"  {p}")
        print(f"{len(failures)} mismatching events")
        sys.exit(1)
    print("all events agree")


if __name__ == "__main__":
    main()
