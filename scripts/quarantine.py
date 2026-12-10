#!/usr/bin/env python3
"""Crash-aware quarantine scheduler for a syzkaller/macOS fuzzing campaign.

See .notes/quarantine-design.md for the full design. In brief: a device that
reboots on every kernel crash must not keep re-hitting known crashes, but must
also never permanently shrink the search space to "everything that ever crashed".

This module is the pure decision core (one JSON state file per manager config);
the fuzz-campaign.py coordinator owns all device I/O (apply config, reboot,
minimize, replay) and calls the functions here at each decision point.

Model (single fixed BKC per campaign, so no probing -- a known crash never stops
crashing until you rebuild, which you don't do mid-campaign):

  - Every new crash starts SUSPECT: recorded but NOT suppressed; the campaign
    resumes with it enabled. It is acted on only when its signature recurs in the
    same config (occurrence_count >= CONFIRM). Nothing is benched on a one-off.
  - On confirmation, classify from the minimized sequence by (distinct calls D,
    call count N). "Call" here is whatever syz-ring-repro blames -- an external
    method or an IOConnectTrap; both are named syscalls and suppress identically:
      HARD        (D==1, N==1): the call alone crashes      -> disable (crash
                                benches go on probation, see below).
      REPETITION  (D==1, N>1):  single-call state buildup -> TOLERATE (stay
                                enabled), escalate to disable only if it recurs
                                TOLERATE_BUDGET times (cost outweighs coverage).
      SOFT        (D>1):        multi-call sequence -> a rotation group; keep
                                exactly one member disabled (crash can't fire),
                                rotate which one so each keeps most of its coverage.
  - disabled_set = HARD (+escalated) calls, seeded into a greedy minimal cover of
    the SOFT groups (a group already covered by a HARD call, or by a shared call
    another group disabled, contributes nothing).
  - Tolerated crashes are still catalogued (dedup, escalation, and reporting).
  - A crash that fires while we believed it suppressed is an ESCAPE: a new trigger
    path for the same signature -> classify and fold it in (a sig may own several
    groups). No pinning.
  - PROBATION (crash benches only): a disabled crash record -- a HARD culprit,
    an escalated REPETITION, a verified CRASH_RING culprit or an unverified
    exhausted lead -- is lifted once the item has had no new coverage for
    max(probation_min_s, probation_gap_factor x the gap between its last two
    coverage increases), counted from the later of the last increase and the
    bench (probation_due; defaults 30 min and 2). Its selectors come back in;
    the record stays. If the SAME signature recurs while on probation it is
    re-benched at once (no triage, not an escape) and the timer restarts from
    the re-bench. Hang benches (hang:<id>, hang-known:<id>, origin "hang") are
    never lifted. The coordinator can turn probation off (crash_probation).

Opt-in path (reuse_known_culprits, campaign-planning.md §3): when the global bug
ledger already proves a signature -- it maps to a bug with a VERIFIED reproducer
-- there is nothing to learn from re-minimizing it in this sample. bench_known()
benches that bug's culprit selectors at the FIRST sighting, with no SUSPECT gate
and no triage, writing the record as a confirmed HARD/DISABLED crash stamped with
the bug it came from (`known_from`). From then on the signature is just another
disabled one: a further on_crash on it is an ESCAPE like any other. Off by
default; a strict time-to-reproducer evaluation leaves it off so every sample
pays its own minimization.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import cfgutil  # noqa: E402
from lib import timefmt  # noqa: E402


SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
RINGREPRO_BIN = Path(os.environ.get(
    "SYZ_RINGREPRO", REPO_ROOT / "bin/darwin_arm64/syz-ring-repro"))

# Categories / dispositions.
HARD, REPETITION, SOFT, SUSPECT = "HARD", "REPETITION", "SOFT", "SUSPECT"
DISABLED, TOLERATED, ROTATING, SUSPECTED = "disabled", "tolerated", "rotating", "suspect"
# A crash bench temporarily lifted (see probation_due): the record keeps its
# culprit and history, its selectors are back in, and a recurrence re-benches.
PROBATION = "probation"
# What a record was benched for. Records written before the field existed are
# told apart by key: every hang key starts with "hang" (hang:<id>, hang-known:<id>).
CRASH, HANG = "crash", "hang"

# Tunable defaults (persisted per state under "params"; see design §14).
DEFAULT_PARAMS = {
    "confirm": 2,          # occurrences in the same config before we act
    "tolerate_budget": 4,  # tolerated REPETITION reboots before escalating to disable
    "stall_threshold": 20000,    # execs-without-new-coverage that triggers a rotation
    "rotate_cap": 200000,        # absolute execs-per-rotation safety cap
    # Crash-bench probation (probation_due): lift a crash bench once the item
    # has gone max(probation_min_s, probation_gap_factor x the gap between its
    # last two coverage increases) without new coverage. Wall-clock seconds.
    "probation_min_s": 1800,
    "probation_gap_factor": 2,
}


def now_iso():
    return timefmt.now_iso()


# --- state io ---------------------------------------------------------------
def init_state(config=None):
    return {
        "config": config,
        "epoch": 0,
        "last_rotation_exec": 0,
        "hard": [],          # permanently disabled selectors (HARD + escalated REP)
        "soft_groups": [],   # [{id, members[], cursor, crash_id, created}]
        "catalog": {},       # {sig: record}
        "params": dict(DEFAULT_PARAMS),
        "_next_group_id": 1,
    }


def load_state(path):
    try:
        with open(path) as f:
            s = json.load(f)
    except (OSError, ValueError):
        return init_state()
    base = init_state()
    for k, v in base.items():
        s.setdefault(k, v)
    for k, v in DEFAULT_PARAMS.items():   # backfill new params
        s["params"].setdefault(k, v)
    return s


def save_state(path, state):
    """Atomic write (temp + rename) so a crash mid-write cannot corrupt the ledger."""
    state["epoch"] = state.get("epoch", 0) + 1
    tmp = "%s.tmp" % path
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _p(state, key):
    return state.get("params", {}).get(key, DEFAULT_PARAMS[key])


# --- pure helpers -----------------------------------------------------------
def distinct_selectors(seq):
    """Sorted distinct selector names in a minimized sequence."""
    return sorted(set(seq))


def max_repeat(seq):
    """Largest number of times any single selector appears (intra-program depth)."""
    return max(Counter(seq).values()) if seq else 0


def classify(dn, n):
    """Category from (distinct selector count, total call count)."""
    if dn <= 1:
        return HARD if n <= 1 else REPETITION
    return SOFT


def disabled_set(state):
    """The selectors to disable right now: the HARD set, seeded into a greedy
    minimal cover of the SOFT groups. Seeding with HARD means a group already
    broken by a permanently-disabled selector (or a rotated member that later
    became HARD) adds nothing. Deterministic given the state."""
    disabled = set(state["hard"])
    for g in state["soft_groups"]:
        members = g["members"]
        if disabled.isdisjoint(members):
            disabled.add(members[g["cursor"] % len(members)])
    return sorted(disabled)


# --- mutations --------------------------------------------------------------
def _add_hard(state, selectors):
    state["hard"] = sorted(set(state["hard"]) | set(selectors))


def add_soft_group(state, members, sig, now):
    """Append a SOFT rotation group, unless one with the same member set exists."""
    members = sorted(set(members))
    for g in state["soft_groups"]:
        if sorted(g["members"]) == members:
            return g
    g = {"id": state["_next_group_id"], "members": members, "cursor": 0,
         "crash_id": sig, "created": now}
    state["_next_group_id"] += 1
    state["soft_groups"].append(g)
    return g


def escalate_repetition(state, rec, now):
    """A tolerated REPETITION crash has cost too many reboots: disable its selector."""
    _add_hard(state, rec["culprit_selectors"][:1])
    rec["category"] = REPETITION
    rec["disposition"] = DISABLED
    rec["benched_at"] = now


def add_path(state, rec, distinct, now):
    """Fold an additional trigger path for an existing crash sig (an escape) into
    suppression: a multi-selector path becomes another SOFT group; a single-selector
    path is disabled outright. greedy_cover then covers all of a sig's paths."""
    if len(distinct) > 1:
        add_soft_group(state, distinct, rec["crash_id"], now)
    else:
        _add_hard(state, distinct)
    # Record the path as well as acting on it. culprit_selectors keeps the FIRST
    # minimized sequence and is deliberately not overwritten, so without this the
    # record reads "sel=[A] esc=1" and there is no way to learn that B is the
    # selector that escaped -- exactly what a disclosure needs to say a bug is
    # reachable by more than one method.
    paths = rec.setdefault("escape_paths", [])
    if distinct and not any(p["selectors"] == list(distinct) for p in paths):
        paths.append({"selectors": list(distinct), "at": now})


# --- the core decision tree -------------------------------------------------
def on_crash(state, sig, seq=None, now=None):
    """Record a crash and update quarantine per the design.

    `seq` is the minimized sequence of selector calls. It may be omitted (None)
    for a cheap SUSPECT sighting: a NEW crash is recorded without a sequence and
    the campaign resumes enabled -- the expensive minimize is deferred until the
    crash recurs (§3). The coordinator MUST provide `seq` on the occurrence that
    confirms a suspect or handles an escape (classification needs it); it may omit
    it for a tolerated recurrence (escalation uses the stored culprit).

    Returns {"decision", "category", "disposition", "disabled"} for logging.
    """
    now = now or now_iso()
    have = seq is not None
    distinct = distinct_selectors(seq) if have else []
    dn, n = len(distinct), (len(seq) if have else 0)

    rec = state["catalog"].get(sig)
    if rec is None:
        rec = {
            "crash_id": sig,
            "origin": origin_of(sig),
            "culprit_selectors": distinct,
            "minimized_sequence": (list(seq) if have else None),
            "category": SUSPECT,
            "disposition": SUSPECTED,
            "occurrence_count": 0,
            "repetition_count": (max_repeat(seq) if have else 0),
            "escaped_count": 0,
            "first_seen": now,
            "last_seen": now,
            "discovery_context": disabled_set(state),
        }
        state["catalog"][sig] = rec
    elif have and not rec.get("minimized_sequence"):
        # First real sequence for a record that was created seq-less (SUSPECT).
        rec["minimized_sequence"] = list(seq)
        rec["culprit_selectors"] = distinct
        rec["repetition_count"] = max_repeat(seq)
    rec["occurrence_count"] += 1
    rec["last_seen"] = now
    disp = rec["disposition"]

    # (0) A crash bench on probation recurred: re-bench it as it was. Not an
    # escape -- the selectors were enabled on purpose -- so nothing to re-learn.
    if disp == PROBATION:
        rebench(state, sig, now, counted=True)
        decision = "probation-recurred"
    # (1) A crash we believed suppressed fired anyway -> a NEW trigger path.
    elif disp in (DISABLED, ROTATING):
        rec["escaped_count"] += 1
        add_path(state, rec, distinct, now)
        decision = "escape"
    # (2) Tolerated REPETITION fired again -> escalate once it costs too much.
    elif disp == TOLERATED:
        if rec["occurrence_count"] >= _p(state, "tolerate_budget"):
            escalate_repetition(state, rec, now)
            decision = "escalated"
        else:
            decision = "tolerated"
    # (3) Still SUSPECT: do not act until confirmed IN THIS CONFIG.
    elif rec["occurrence_count"] < _p(state, "confirm"):
        rec["disposition"] = SUSPECTED
        decision = "suspect"
    # (4) Confirmed -> classify and act.
    else:
        cat = classify(dn, n)
        rec["category"] = cat
        if cat == HARD:
            _add_hard(state, distinct)
            rec["disposition"] = DISABLED
            rec["benched_at"] = now
        elif cat == SOFT:
            add_soft_group(state, distinct, sig, now)
            rec["disposition"] = ROTATING
        else:  # REPETITION
            rec["disposition"] = TOLERATED
            if rec["occurrence_count"] >= _p(state, "tolerate_budget"):
                escalate_repetition(state, rec, now)
        decision = "confirmed"

    return {"decision": decision, "category": rec["category"],
            "disposition": rec["disposition"], "disabled": disabled_set(state)}


def count_exhausted(state, sig, now=None):
    """Count a recurrence of a signature whose minimization produced nothing to
    bench (no reproduction, or only the whole ring).

    on_crash cannot take it: past `confirm` a seq-less SUSPECT would be classified
    from an empty sequence. Counted on the record like any occurrence, plus
    exhausted_count, the recurrences since its last lead was benched -- the
    coordinator benches one once that reaches tolerate_budget (lead_due).
    """
    now = now or now_iso()
    rec = state["catalog"].get(sig)
    if rec is None:
        on_crash(state, sig, None, now)
        rec = state["catalog"][sig]
    else:
        rec["occurrence_count"] += 1
        rec["last_seen"] = now
    rec["exhausted_count"] = rec.get("exhausted_count", 0) + 1
    return rec["exhausted_count"]


def lead_due(state, count):
    """True when an exhausted signature has recurred often enough to bench a lead."""
    return count >= _p(state, "tolerate_budget")


def bench_lead(state, sig, seq, source, now=None, verified=False):
    """Bench an UNVERIFIED lead: selectors that were never shown to reproduce sig.

    Used where minimization could not produce a culprit (the program running when
    an exhausted signature recurred) or produced something other than the target
    crash (a program that kept hanging). One selector is disabled outright; several
    become a SOFT group, so only one of them is off at a time -- the gentle option,
    since the evidence is weak. Recorded under `leads` with its source, never as
    the record's minimized_sequence, so it is not mistaken for a reproducer.
    Returns on_crash's summary, or None when seq names no selector.

    verified=True is for a culprit that WAS shown to reproduce, but has no
    on_crash path: a hang minimized by triage (--target-hang) and re-checked to
    hang alone. It is benched the same way -- one selector off, several rotating;
    on_crash's REPETITION tolerance does not fit a program that costs a reboot
    every time -- and recorded as the record's minimized sequence and culprit,
    so status and `replay` treat it as a reproducer.
    """
    now = now or now_iso()
    distinct = distinct_selectors(seq or [])
    if not distinct:
        return None
    rec = state["catalog"].get(sig)
    if rec is None:
        on_crash(state, sig, None, now)
        rec = state["catalog"][sig]
    if len(distinct) > 1:
        add_soft_group(state, distinct, sig, now)
        cat, disp = SOFT, ROTATING
    else:
        _add_hard(state, distinct)
        cat, disp = HARD, DISABLED
        rec["benched_at"] = now
    if rec["disposition"] not in (DISABLED, ROTATING):
        rec["category"], rec["disposition"] = cat, disp
    rec.setdefault("leads", []).append(
        {"selectors": distinct, "source": str(source), "at": now, "verified": bool(verified)})
    if verified:
        rec["minimized_sequence"] = list(seq)
        rec["culprit_selectors"] = distinct
        rec["culprit"] = str(source)
    rec["exhausted_count"] = 0
    return {"decision": "lead", "category": rec["category"],
            "disposition": rec["disposition"], "disabled": disabled_set(state)}


def bench_known(state, sig, selectors, bug_id=None, now=None):
    """Bench a signature the global bug ledger already proves, at FIRST sighting.

    The opt-in reuse_known_culprits path (see the module docstring): `sig` maps to
    a ledger bug whose reproducer is VERIFIED, with culprit `selectors`, so we skip
    both the SUSPECT gate and any triage and disable those selectors outright. The
    record is written as a confirmed HARD/DISABLED crash -- culprit_selectors and
    minimized_sequence are the selectors (one call each) -- and stamped with
    `known_from` = bug_id, so status and replay can say it was benched from the
    ledger rather than minimized in this sample. The signature then behaves like
    any other disabled one: a later on_crash on it is an ESCAPE. Returns on_crash's
    summary shape with decision "bench-known".
    """
    now = now or now_iso()
    selectors = list(selectors)
    # Capture what was disabled BEFORE this bench, so discovery_context reads the
    # same as on_crash's (the surface the crash was seen against, not including
    # the selectors we are about to add for it).
    context = disabled_set(state)
    _add_hard(state, selectors)
    rec = state["catalog"].get(sig)
    if rec is None:
        rec = {
            "crash_id": sig,
            "culprit_selectors": selectors,
            "minimized_sequence": list(selectors),
            "category": HARD,
            "disposition": DISABLED,
            "occurrence_count": 0,
            "repetition_count": max_repeat(selectors),
            "escaped_count": 0,
            "first_seen": now,
            "last_seen": now,
            "discovery_context": context,
            "known_from": bug_id,
            "origin": origin_of(sig),
        }
        state["catalog"][sig] = rec
    else:
        # An existing record (e.g. a prior SUSPECT sighting) is promoted to the
        # benched culprit the ledger hands us.
        rec["culprit_selectors"] = selectors
        rec["minimized_sequence"] = list(selectors)
        rec["category"] = HARD
        rec["disposition"] = DISABLED
        rec["known_from"] = bug_id
    rec["benched_at"] = now
    rec["occurrence_count"] += 1
    rec["last_seen"] = now
    return {"decision": "bench-known", "category": rec["category"],
            "disposition": rec["disposition"], "disabled": disabled_set(state)}


# --- rotation ---------------------------------------------------------------
def maybe_rotate(state, exec_total, execs_since_cov):
    """Advance every SOFT group's disabled member if a rotation is due: PRIMARY on
    coverage stall (execs since the last new coverage >= stall_threshold), SECONDARY
    on the absolute rotate_cap. Returns True if the disabled set changed (the
    coordinator must then re-apply the config and resume).

    `exec_total` is the CURRENT run's exec count. syz-manager resets it to 0 on
    every (re)start, and a rotation restarts the run, so it doubles as "execs since
    the last rotation" -- no cross-run delta bookkeeping needed.
    """
    if not state["soft_groups"]:
        return False
    due = (execs_since_cov >= _p(state, "stall_threshold")
           or exec_total >= _p(state, "rotate_cap"))
    if not due:
        return False
    for g in state["soft_groups"]:
        g["cursor"] = (g["cursor"] + 1) % len(g["members"])
    state["last_rotation_exec"] = exec_total   # kept for observability only
    return True


# --- crash-bench probation ------------------------------------------------
# A HARD crash bench used to be permanent. On a driver whose deep code is only
# reachable through the call that panics, that froze coverage for the rest of
# the run. Probation lifts a crash bench once the item has stalled for long
# enough, and puts it straight back if the same signature recurs. Hang benches
# are NOT in scope: a hang costs a reboot and a stuck executor every time, and
# they stay permanent. SOFT groups have their own rotation.
def origin_of(sig, rec=None):
    """CRASH or HANG: the record's `origin`, else from the key (old records)."""
    if rec and rec.get("origin") in (CRASH, HANG):
        return rec["origin"]
    return HANG if str(sig).startswith("hang") else CRASH


def record_hard_selectors(rec):
    """The single selectors a record put into the HARD set: its culprit when it
    was classified HARD (the first one for an escalated REPETITION), each
    single-selector lead, each single-selector escape path."""
    out = []
    if rec.get("category") in (HARD, REPETITION) and rec.get("culprit_selectors"):
        out += rec["culprit_selectors"][:1]
    for x in (rec.get("leads") or []) + (rec.get("escape_paths") or []):
        if len(x.get("selectors") or []) == 1:
            out += x["selectors"]
    return sorted(set(out))


def probation_selectors(state, sig):
    """What lifting sig's bench would put back: its HARD selectors that are
    benched now and that no OTHER disabled record (a hang, another crash) also
    holds. [] when sig is not an eligible crash bench."""
    rec = state["catalog"].get(sig)
    if not rec or rec.get("disposition") != DISABLED or origin_of(sig, rec) != CRASH:
        return []
    mine = set(record_hard_selectors(rec)) & set(state["hard"])
    for other, r in state["catalog"].items():
        if other != sig and r.get("disposition") == DISABLED:
            mine -= set(record_hard_selectors(r))
    return sorted(mine)


def coverage_increase_times(lines):
    """Sorted distinct times at which a PC appeared for the first time, from
    cover-log lines ("0x<pc> <unix_time>") given oldest first. A line without a
    time still marks its PC as seen, but adds no time."""
    seen, times = set(), set()
    for ln in lines:
        f = ln.split()
        if not f or f[0] in seen:
            continue
        seen.add(f[0])
        if len(f) >= 2:
            try:
                times.add(float(f[1]))
            except ValueError:
                pass
    return sorted(times)


def bench_epoch(rec):
    """When the record was last (re-)benched, as epoch seconds (None if unknown).
    Records older than benched_at fall back to their last lead, then last_seen."""
    marks = [timefmt.to_epoch(rec[k]) for k in ("rebenched_at", "benched_at") if rec.get(k)]
    marks = [x for x in marks if x is not None]
    if marks:
        return max(marks)
    leads = rec.get("leads") or []
    return timefmt.to_epoch((leads[-1].get("at") if leads else None) or rec.get("last_seen"))


def probation_due(state, rec, now, cover_times):
    """The probation timer for one crash bench. Pure.

    t_last/t_prev are the item's last two coverage increases (epoch seconds),
    gap = t_last - t_prev (0 with fewer than two), and
    t_ref = max(t_last, the record's latest (re-)bench) -- so a bench placed on
    a run that had already stalled still waits a full window. Due when
    now - t_ref >= max(probation_min_s, probation_gap_factor x gap).
    Returns {"due", "t_last", "gap", "wait", "idle"}.
    """
    times = sorted(cover_times or [])
    t_last = times[-1] if times else None
    gap = (times[-1] - times[-2]) if len(times) >= 2 else 0.0
    wait = max(float(_p(state, "probation_min_s")), _p(state, "probation_gap_factor") * gap)
    refs = [x for x in (t_last, bench_epoch(rec)) if x is not None]
    t_ref = max(refs) if refs else now
    idle = now - t_ref
    return {"due": idle >= wait, "t_last": t_last, "gap": gap, "wait": wait, "idle": idle}


def unbench(state, sig, now=None, timer=None):
    """Put sig's crash bench on probation: its selectors leave the HARD set
    (the record, its culprit and history stay). Returns the selectors lifted,
    [] when there is nothing to lift (not eligible, or all held by others)."""
    now = now or now_iso()
    sels = probation_selectors(state, sig)
    if not sels:
        return []
    rec = state["catalog"][sig]
    state["hard"] = sorted(set(state["hard"]) - set(sels))
    rec["disposition"] = PROBATION
    rec["origin"] = CRASH
    rec["probation_selectors"] = sels
    rec["unbenched_at"] = now
    rec["windows"] = rec.get("windows", 0) + 1
    if timer:
        rec["probation_gap_s"] = round(timer["gap"], 1)
        rec["probation_wait_s"] = round(timer["wait"], 1)
    return sels


def rebench(state, sig, now=None, counted=False):
    """A crash on probation recurred: back to DISABLED with the same selectors
    and category, the re-bench time set (it restarts the timer). `counted`:
    the caller (on_crash) already counted the occurrence."""
    now = now or now_iso()
    rec = state["catalog"][sig]
    _add_hard(state, rec.get("probation_selectors") or record_hard_selectors(rec))
    rec["disposition"] = DISABLED
    rec["rebenched_at"] = now
    rec["probation_recurrences"] = rec.get("probation_recurrences", 0) + 1
    if not counted:
        rec["occurrence_count"] += 1
        rec["last_seen"] = now
    return {"decision": "probation-recurred", "category": rec["category"],
            "disposition": rec["disposition"], "disabled": disabled_set(state)}


# --- culprit -> sequence ----------------------------------------------------
# The one grammar-dependent step: turning a minimized .syz reproducer into the
# selector sequence classify() needs. Offline (no device), but it shells out to
# syz-ring-repro because only the Go side knows the descriptions. Deriving the
# sequence from the file is also the only way to get it *right*: selector names
# contain '$', so hand-typing them into --seq invites the shell to eat the
# variant suffix.
def ringrepro_cmd():
    """argv prefix for syz-ring-repro: the built binary, else a dev `go run`."""
    if RINGREPRO_BIN.exists():
        return [str(RINGREPRO_BIN)]
    return ["go", "run", "./tools/syz-ring-repro"]


def emit_syscalls(culprit, out=None, log=None):
    """The distinct syscall names a minimized culprit needs, via -emit-json.

    Writes syscalls.json next to the culprit unless `out` is given. Raises
    RuntimeError if the tool fails or writes no readable list.
    """
    culprit = Path(culprit)
    if not culprit.exists():
        raise RuntimeError("culprit not found: %s" % culprit)
    out = Path(out) if out else culprit.parent / "syscalls.json"
    cmd = ringrepro_cmd() + ["-emit-json", "-json-out", str(out), str(culprit)]
    if log:
        log("$ %s" % " ".join(cmd))
    rc = subprocess.run(cmd, cwd=str(REPO_ROOT)).returncode
    if rc != 0:
        raise RuntimeError("syz-ring-repro -emit-json exited %d on %s" % (rc, culprit))
    try:
        with open(out) as f:
            doc = json.load(f)
    except (OSError, ValueError):
        doc = None
    if not doc or "syscalls" not in doc:
        raise RuntimeError("no readable syscall list at %s" % out)
    return doc["syscalls"]


def count_calls(text, name):
    """How many times `name` is called in a serialized program.

    Line-anchored and paren-terminated so a return-value binding (`r0 = name(`)
    counts and a longer selector that merely starts with `name` (..._1 vs ..._10)
    does not.
    """
    pat = re.compile(r"^\s*(?:r\d+\s*=\s*)?%s\(" % re.escape(name))
    return sum(1 for line in text.splitlines() if pat.match(line))


def culprit_sequence(culprit, log=None):
    """A minimized culprit as the selector sequence classify() consumes.

    -emit-json gives the distinct connect-call names -- methods and traps alike
    (grammar-accurate). For a single-call culprit we expand to N entries by
    counting its calls in the program text, so HARD (one call) and REPETITION
    (many calls) are told apart. With D>1 the count is irrelevant -- SOFT either
    way.
    """
    names = emit_syscalls(culprit, log=log)
    if len(names) != 1:
        return list(names)
    sel = names[0]
    try:
        n = count_calls(Path(culprit).read_text(errors="replace"), sel)
    except OSError:
        n = 1
    return [sel] * max(n, 1)


# --- cli --------------------------------------------------------------------
def _load(args):
    return load_state(args.state)


def cmd_init(args):
    s = init_state(config=args.config)
    save_state(args.state, s)
    print("initialized %s (config=%s)" % (args.state, args.config))


def _config_path(args, state):
    """The manager config this state governs: --config override, else the one
    recorded at init time."""
    return getattr(args, "config", None) or state.get("config")


def read_config(path):
    """Parse a manager config the way syz-manager does (see cfgutil)."""
    return cfgutil.load(path)


def write_disable_syscalls(cfg_path, want):
    """Set the config's disable_syscalls to exactly `want` (atomic). Returns True
    if the file changed.

    Exact, not incremental: a selector that rotated back in must also come *out*
    of the config, so the config always mirrors the scheduler.
    """
    c = read_config(cfg_path)
    if list(c.get("disable_syscalls", [])) == list(want):
        return False
    if want:
        c["disable_syscalls"] = list(want)
    else:
        c.pop("disable_syscalls", None)
    tmp = "%s.tmp" % cfg_path
    with open(tmp, "w") as f:
        json.dump(c, f, indent=4)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, cfg_path)
    return True


def known_selectors(cfg_path):
    """The config's enable_syscalls, or None when it has no explicit list (then
    every name is plausible and we cannot validate)."""
    try:
        c = read_config(cfg_path)
    except (OSError, ValueError, TypeError):
        return None
    names = c.get("enable_syscalls")
    return set(names) if names else None


def check_seq(seq, cfg_path):
    """Reject selector names the config never enables.

    This exists for one specific footgun: call names contain a '$', so
    --seq "syz_IOConnectCallMethod$Foo_5" in double quotes lets the shell expand
    $Foo_5 to nothing and silently quarantines the bare generic name. Use single
    quotes. Returns a list of unknown names. Trap names have the same shape
    (syz_IOConnectTrap2$Foo_7) and the same footgun.
    """
    known = known_selectors(cfg_path)
    if known is None:
        return []
    return [n for n in seq if n not in known]


def cmd_apply(args):
    s = _load(args)
    want = disabled_set(s)
    for k in want:
        print(k)
    cfg = _config_path(args, s)
    if args.print_only:
        return
    if not cfg:
        sys.exit("no config recorded in %s; pass --config, or --print to only "
                 "list the set" % args.state)
    try:
        changed = write_disable_syscalls(cfg, want)
    except (OSError, ValueError) as e:
        sys.exit("cannot update %s: %s" % (cfg, e))
    print("%s disable_syscalls (%d) in %s"
          % ("wrote" if changed else "already current:", len(want), cfg))
    if changed:
        print("restart the session for it to take effect "
              "(scripts/fuzz-session.py resume ...)")


def cmd_crash(args):
    s = _load(args)
    if args.culprit:
        try:
            seq = culprit_sequence(args.culprit, log=lambda m: print(m, file=sys.stderr))
        except RuntimeError as e:
            sys.exit(str(e))
        print("culprit %s -> %s" % (args.culprit, ",".join(seq)), file=sys.stderr)
    else:
        seq = [x for x in (args.seq.split(",") if args.seq else []) if x]
    unknown = check_seq(seq, _config_path(args, s))
    if unknown:
        sys.exit("--seq names not in the config's enable_syscalls: %s\n"
                 "call names contain '$' -- quote them with SINGLE quotes, "
                 "e.g. --seq 'syz_IOConnectCallMethod$Driver_5' or "
                 "'syz_IOConnectTrap2$Driver_7'" % ", ".join(unknown))
    res = on_crash(s, args.sig, seq)
    save_state(args.state, s)
    print("%-9s %s [%s] disabled=%s" % (
        res["decision"], args.sig, res["category"], res["disabled"]))


def cmd_rotate(args):
    s = _load(args)
    changed = maybe_rotate(s, args.exec_total, args.since_cov)
    if changed:
        save_state(args.state, s)
    print("%s  disabled=%s" % ("rotated" if changed else "no rotation",
                               disabled_set(s)))


def cmd_status(args):
    s = _load(args)
    print("config=%s epoch=%d last_rotation_exec=%d"
          % (s["config"], s["epoch"], s["last_rotation_exec"]))
    print("disabled now: %s" % disabled_set(s))
    if s["hard"]:
        print("hard: %s" % s["hard"])
    for g in s["soft_groups"]:
        cur = g["members"][g["cursor"] % len(g["members"])]
        print("soft group %d (crash %s): %s  disabled->%s"
              % (g["id"], g["crash_id"], g["members"], cur))
    if s["catalog"]:
        print("catalog:")
        for sig, c in s["catalog"].items():
            print("  %s %-10s %-9s occ=%d rep=%d esc=%d culprit=%s"
                  % (sig, c["category"], c["disposition"], c["occurrence_count"],
                     c["repetition_count"], c["escaped_count"], c["culprit_selectors"]))
            if c.get("windows"):
                print("    probation: %d window(s), last unbenched %s%s"
                      % (c["windows"], c.get("unbenched_at"),
                         ", re-benched %s" % c["rebenched_at"] if c.get("rebenched_at") else ""))


def cmd_replay_list(args):
    """Print each catalogued crash's minimized sequence (end-of-campaign replay)."""
    s = _load(args)
    for sig, c in s["catalog"].items():
        print("%s\t%s" % (sig, ",".join(c["minimized_sequence"])))


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--state", required=True, help="per-config quarantine state JSON")
    sub = ap.add_subparsers(dest="cmd")

    pi = sub.add_parser("init", help="create a fresh state")
    pi.add_argument("--config", help="manager config this state governs")
    pi.set_defaults(func=cmd_init)

    pa = sub.add_parser("apply", help="write the disabled set into the manager config")
    pa.add_argument("--config", help="config to write (default: the one from init)")
    pa.add_argument("--print", dest="print_only", action="store_true",
                    help="only list the set, do not touch the config")
    pa.set_defaults(func=cmd_apply)
    sub.add_parser("status", help="print scheduler state").set_defaults(func=cmd_status)
    sub.add_parser("replay-list", help="print each crash's minimized sequence").set_defaults(func=cmd_replay_list)

    pc = sub.add_parser("crash", help="record a crash (sig + minimized sequence)")
    pc.add_argument("--sig", required=True)
    src = pc.add_mutually_exclusive_group()
    src.add_argument("--culprit", help="minimized .syz reproducer; the sequence is "
                                       "derived from it (preferred over --seq)")
    src.add_argument("--seq", help="minimized sequence, comma-separated selector names "
                                   "(use SINGLE quotes: names contain '$')")
    pc.add_argument("--config", help="config to validate --seq against "
                                     "(default: the one from init)")
    pc.set_defaults(func=cmd_crash)

    pr = sub.add_parser("rotate", help="rotate SOFT groups if due")
    pr.add_argument("--exec-total", type=int, required=True, dest="exec_total")
    pr.add_argument("--since-cov", type=int, required=True, dest="since_cov",
                    help="executed test cases since the last new coverage")
    pr.set_defaults(func=cmd_rotate)

    args = ap.parse_args()
    if not getattr(args, "func", None):
        ap.print_help()
        sys.exit(2)
    args.func(args)


if __name__ == "__main__":
    main()
