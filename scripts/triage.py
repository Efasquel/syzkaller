#!/usr/bin/env python3
"""Autonomous crash-minimization driver over syz-ring-repro + crash_fingerprint.

Takes a ring buffer of crashing programs and reduces it to a minimal, verified
reproducer, capturing and deduplicating every panic along the way. It is a
resumable state machine because the work reboots the box: each minimization
subset that reproduces panics the kernel, which kills this driver. So the driver
is written to advance as far as one boot allows and resume on the next launch,
with a launchd agent (install) relaunching it after every reboot.

A crash job has one device stage, CRASH_RING: syz-ring-repro -crash-ring over
a COPY of the ring (taken into the job dir at `new`, executing marker
included: the workdir ring is overwritten as soon as fuzzing resumes) up to
the program executing at the panic. It replays the ring, finds the slots the
panic needs, statically reduces and probes their merged program, reduces its
method calls, and verifies (see ringhang.go). Each positive is a panic, so a
reboot; a probe that hangs is another bug, diagnosed and rebooted for, which
the minimizer then records as not reproducing -- it does not end the job.
The job is bounded by the same reboot budget as a hang job (hang_max_reboots,
HANG_MAX_REBOOTS), counting every reboot (positives, the verification, hangs);
past it the job ends STUCK "crash-budget". See run_crash_ring.

`new --merge-pipeline` keeps the old crash path instead (stored in the job):
  MERGE          syz-ring-repro -merge -static   (offline: no device, no reboot)
  MINIMIZE_CONN  syz-ring-repro -minimize-conn    (device; reboots on each crash)
  MINIMIZE_CALLS syz-ring-repro -minimize-calls   (device; reboots on each crash)
  DONE           minimal culprit.syz verified
It merges the WHOLE ring into one program and searches its connections; on a
real campaign that was 272 calls on 79 connections, and 33k probes over two
hours (every subset of up to 3 connections) never ran the full program once
and never reproduced. Crash jobs created before CRASH_RING keep this path.

A job made with --target-hang minimizes toward a HANG instead of a panic, in
one stage of its own, HANG_RING: syz-ring-repro -hang-ring over the ring up to
the program that wedged (replay the ring, find the slots the hang needs, reduce
their method calls, verify; see ringhang.go). A probe that never returns
reproduces; each wedges the executor, so it costs a reboot -- progress, not an
obstacle -- and the job is bounded by its hang_max_reboots (HANG_MAX_REBOOTS)
instead of MAX_HANGS. See run_hang_ring and handle_hang_found. A --target-hang
job created before HANG_RING existed keeps the MERGE/MINIMIZE_* path.

Each launch: (1) reconcile — scan the panic dirs for reports that appeared since
last time, fingerprint + dedup them into signatures.json, archive the report;
(2) run the current stage to completion this boot; (3) advance when its checkpoint
shows a verified culprit. syz-ring-repro owns the per-subset checkpoint
(conn_state/call_state.json), so a reboot mid-stage loses nothing; this driver
owns the cross-stage state and the crash ledger.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import crash_fingerprint as cf  # noqa: E402
from lib import bootinfo  # noqa: E402
from lib import timefmt  # noqa: E402
from lib.tablefmt import tabulate  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
TRIAGE_ROOT = REPO_ROOT / "triage"
STATE_DIR = TRIAGE_ROOT / ".state"
LAUNCHD_DIR = Path.home() / "Library" / "LaunchAgents"

# Panic reports land here after a bare-metal crash+reboot. Mirrors fuzz-session.
PANIC_DIRS = [
    Path(os.environ.get("SYZ_PANIC_DIR", "/Library/Logs/DiagnosticReports")),
    Path(os.environ.get("SYZ_KERNEL_PANIC_DIR", "/private/var/tmp/kernel_panics")),
]
PANIC_GLOBS = ("*.panic", "*.ips", "*.kernel.core.log")

# Ordered stages. Each names the artifact it consumes and the checkpoint it
# writes; MERGE is offline, the two MINIMIZE stages drive the device.
STAGES = ("MERGE", "MINIMIZE_CONN", "MINIMIZE_CALLS", "DONE")

# STUCK is terminal but is NOT in STAGES: it is not a step on the way to DONE,
# it is where a job stops when minimization has proved it cannot do better. A
# stage that can no longer make progress must SAY so -- returning "not finished,
# relaunch me" forever is what burned six triage advances on a real campaign and
# would have consumed all forty before halting.
STUCK = "STUCK"
TERMINAL = ("DONE", STUCK)

# REPLAY_RING is not in STAGES either: it is a detour, taken only when no subset
# of the merged program reproduced. It replays the ring exactly as fuzzed -- every
# slot as its own program -- and its answer decides what kind of STUCK the job
# ends in. Going on to MINIMIZE_CALLS would make no sense without a culprit.
REPLAY = "REPLAY_RING"

# HANG_RING is the one device stage of a --target-hang job: syz-ring-repro
# -hang-ring runs the whole ring-hang pipeline (steps 0-3) and writes its answer
# to ring_hang.json. Not in STAGES: it ends in DONE or STUCK directly.
HANG_RING = "HANG_RING"
HANG_RING_STATE = "ring_hang.json"
HANG_RING_STAGE_FILES = ("slot_state.json", "merged_state.json", "xcall_state.json")

# CRASH_RING is the one device stage of a crash job (unless made with
# --merge-pipeline): syz-ring-repro -crash-ring, the same pipeline with a panic
# as the positive, writing its answer to ring_crash.json. Its stage checkpoints
# carry a prefix, so they are never a hang job's. Not in STAGES either.
CRASH_RING = "CRASH_RING"
CRASH_RING_STATE = "ring_crash.json"
CRASH_RING_STAGE_FILES = tuple("crash_" + f for f in HANG_RING_STAGE_FILES)

# How a job's STUCK is read by whoever benches its result. These kinds have no
# culprit worth benching: the "culprit" is the whole merged program or ring, or
# (crash-budget) nothing verified before the reboot budget ran out.
NO_CULPRIT_KINDS = ("no-repro", "ring-only", "ring-unverified", "ring-other", "crash-budget")

# A program that hangs wedges the executor in the kernel, holding the coverage
# device until the box reboots. Each hang costs one reboot; after MAX_HANGS in a
# job the hang is the answer, and the job stops (STUCK, kind "hang").
MAX_HANGS = 3

# A --target-hang job reboots on every positive (each probe that hangs), so its
# cost is counted in reboots, not hangs. A ring-hang job (HANG_RING) typically
# spends 4: the ring replay, the slot culprit (enumeration's only positive is
# the answer), the merged program or the cross-slot reduction, and the
# verification. A ddmin fallback adds one per halving, and panics from other
# bugs one each. The default was 12 for the one-slot search; a ring search over
# up to ten slots needs more room, and a reboot of the box is the cost of one
# probe that hangs, not a risk in itself (the failed-boot counter that sends a
# Mac to Recovery counts boots that FAIL, not reboots; README "Failed boots").
# Past the budget the job ends STUCK ("hang-budget") with the smallest program
# seen to hang. Per job: `new --hang-max-reboots`, stored as hang_max_reboots.
# A CRASH_RING job has the same budget, under the same key: there every positive
# is a panic, and every panic -- like each hang a probe runs into -- is a reboot.
# Past it that job ends STUCK "crash-budget".
HANG_MAX_REBOOTS = 30
SESSION = SCRIPT_DIR / "fuzz-session.py"
# Needs a sudoers rule for the running user (see fuzz-run-setup.md):
#   fuzz ALL=(root) NOPASSWD: /sbin/shutdown -r now
REBOOT_CMD = ["/usr/bin/sudo", "-n", "/sbin/shutdown", "-r", "now"]


# --- small utilities ---------------------------------------------------------
def now_iso():
    return timefmt.now_iso()


def log(msg):
    sys.stdout.write("%s  %s\n" % (timefmt.stamp(), msg))
    sys.stdout.flush()


def die(msg):
    sys.stderr.write("error: %s\n" % msg)
    sys.exit(1)


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


# --- job definition + state --------------------------------------------------
# A job's state lives in one JSON file. It is both the definition (paths, device
# flags) and the live state (stage, watermark, ledger), so a single durable write
# advances everything atomically. Two homes for that file: the legacy one, under
# .state/<name>.json keyed by a globally-unique name; and, for a path-addressed
# job, <job-dir>/job.json INSIDE the job's own dir, so the job can live anywhere
# (e.g. under its campaign item) and nothing has to be unique but the path. A
# job records its own home in "state_path" so save_job writes back to the right
# place regardless of how it was addressed.
def state_path(name):
    return STATE_DIR / ("%s.json" % name)


def load_job(arg):
    """Load a job addressed by name OR by path.

    This is what lets a job's state live inside its own dir: `arg` may be the
    job dir (we read <dir>/job.json), the state file itself, or -- for legacy
    jobs -- a bare name resolved under STATE_DIR. We try the path interpretations
    first so a name that happens to match neither a dir nor a file still falls
    through to the legacy lookup unchanged.
    """
    p = Path(arg)
    if p.is_dir() and (p / "job.json").is_file():
        st = read_json(p / "job.json")
    elif p.is_file():
        st = read_json(p)
    else:
        st = read_json(state_path(arg))
    if st is None:
        die("no such triage job: %s (see: triage.py list)" % arg)
    return st


def save_job(st):
    st["updated_at"] = now_iso()
    # Write back to wherever this job's state lives: its own dir when it is
    # path-addressed, else the legacy .state/<name>.json.
    write_json(st.get("state_path") or state_path(st["name"]), st)


def job_dir(st):
    return Path(st["dir"])


# syz-ring-repro's per-probe output. One minimization once wrote 33,267 lines of
# it into the campaign's launchd log, burying the coordinator's decisions; it is
# forensics for a job that went wrong, so it lives in the job, beside its state.
# Rotated by rename (one generation kept), never truncated in place.
PROBES_MAX_MB = 20


def probes_out(st):
    """<job>/probes.log opened for appending, rotated to probes.log.1 first
    when it has outgrown PROBES_MAX_MB. Hand it to a probe as stdout/stderr."""
    path = job_dir(st) / "probes.log"
    try:
        if path.stat().st_size > PROBES_MAX_MB * 1024 * 1024:
            path.replace(path.with_name("probes.log.1"))
    except OSError:
        pass
    return open(path, "a")


def run_probe(st, cmd):
    """Run one syz-ring-repro command in the job's scratch cwd, its output to
    probes.log. Returns its exit code."""
    with probes_out(st) as out:
        out.write("\n%s  $ %s\n" % (timefmt.stamp(), " ".join(cmd)))
        out.flush()
        return subprocess.run(cmd, cwd=str(exec_scratch(st)), stdout=out,
                              stderr=subprocess.STDOUT).returncode


def is_path_addressed(st):
    """True when the job's state lives inside its own dir rather than under
    STATE_DIR. These jobs do not assume a globally-unique name, so anything
    keyed by name (launchd label, log file) has to fold in the path instead."""
    sp = st.get("state_path")
    return bool(sp and Path(sp).resolve() != state_path(st["name"]).resolve())


def job_ident(st):
    """The CLI argument that re-addresses this job after a relaunch.

    For a path-addressed job it is the job dir (absolute, so it survives being
    re-run from launchd's WorkingDirectory, and round-trips through load_job via
    <dir>/job.json); for a legacy job it is the short, unique name.
    """
    return str(job_dir(st)) if is_path_addressed(st) else st["name"]


def exec_scratch(st):
    """A writable cwd for the executor that syz-ring-repro spawns.

    The executor creates its shmem file and per-program tmpdir RELATIVE TO ITS
    CWD (`syz.XXXXXX`, `./syzkaller.XXXXXX` in executor/common.h). It inherits
    our cwd, which under launchd is the job's WorkingDirectory -- the shared tree
    root, which the fuzzing user can read but not write. The executor then dies at
    startup with "SYZFAIL: shmem open failed ... errno 13", every probe reads as
    an executor error, and minimization concludes nothing reproduces having never
    executed a single program. Give it the job dir, which the running user owns.
    """
    d = job_dir(st) / "exec"
    d.mkdir(parents=True, exist_ok=True)
    return d


def ringrepro_cmd(st, *args):
    """Base syz-ring-repro argv with the job's device flags, plus args."""
    cmd = [st["ringrepro"], "-executor", st["executor"]]
    for k, v in (st.get("flags") or {}).items():
        cmd.append("-%s" % k)
        if v is not True:            # bool flags are bare
            cmd.append(str(v))
    return cmd + list(args)


# --- panic reconcile (capture + fingerprint + dedup) -------------------------
def report_mtime(p):
    try:
        return p.stat().st_mtime
    except OSError:
        return 0


def scan_reports(since_epoch):
    """Panic reports across PANIC_DIRS with mtime strictly after since_epoch,
    oldest first. Dotfiles (.contents.panic etc.) are skipped."""
    found = {}
    for d in PANIC_DIRS:
        if not d.is_dir():
            continue
        for g in PANIC_GLOBS:
            for p in d.glob(g):
                if p.name.startswith("."):
                    continue
                t = report_mtime(p)
                if t > since_epoch:
                    found[p] = t
    return sorted(found, key=found.get)


def reconcile_panics(st):
    """Fingerprint and record every panic that appeared since the last launch.

    Returns the list of newly-recorded incidents. The first panic seen fixes the
    job's target signature (the bug being minimized); a later panic with a
    DIFFERENT signature is flagged — it means minimization tripped a second bug,
    which the operator should know about before trusting the reproducer.
    """
    watermark = st.get("panic_watermark", 0)
    reports = scan_reports(watermark)
    if not reports:
        return []

    sig_store = cf.load_store(job_dir(st) / "signatures.json")
    reports_dir = job_dir(st) / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    new_incidents = []

    for r in reports:
        try:
            fp = cf.fingerprint(str(r))
        except Exception as e:  # noqa: BLE001 - a bad report must not stall triage
            log("could not fingerprint %s: %s" % (r.name, e))
            continue
        status = cf.classify(fp, sig_store, report_name=r.name)
        # Archive the report next to the ledger so the incident is reproducible.
        try:
            shutil.copy2(r, reports_dir / r.name)
        except OSError as e:
            log("could not archive %s: %s" % (r.name, e))

        incident = {"at": now_iso(), "report": r.name,
                    "signature": fp["signature"], "title": fp["title"],
                    "kext": fp["crashing_kext"], "status": status,
                    "stage": st.get("stage")}
        st.setdefault("incidents", []).append(incident)
        new_incidents.append(incident)

        if st.get("target_hang"):
            # Minimizing a hang: there is no target panic, so every panic is a
            # different bug that a probe ran into.
            incident["other"] = True
            log("WARNING: panic %s (%s) while minimizing a hang -- a different bug"
                % (fp["signature"], fp["title"]))
        elif st.get("target_signature") is None:
            st["target_signature"] = fp["signature"]
            log("target signature set: %s  %s  %s"
                % (fp["signature"], fp["crashing_kext"], fp["title"]))
        elif fp["signature"] != st["target_signature"]:
            incident["other"] = True
            log("WARNING: new signature %s (%s) differs from target %s -- a "
                "second bug surfaced during minimization"
                % (fp["signature"], fp["title"], st["target_signature"]))
        else:
            log("panic %s matches target signature %s (%s)"
                % (r.name, fp["signature"], status))

        st["panic_watermark"] = max(st.get("panic_watermark", 0), report_mtime(r))

    cf.save_store(job_dir(st) / "signatures.json", sig_store)
    save_job(st)
    return new_incidents


# --- stage runners -----------------------------------------------------------
def stage_verified(state_json):
    """True when a syz-ring-repro checkpoint records a verified culprit."""
    s = read_json(state_json)
    return bool(s and s.get("verified_crash"))


def stage_exhausted(state_json):
    """True when the checkpoint says the search is finished and its answer has
    already failed re-check -- relaunching cannot change the outcome."""
    s = read_json(state_json)
    return bool(s and s.get("exhausted"))


def stage_no_repro(state_json):
    """True when NOT ONE probe in the whole search reproduced the crash.

    This separates two outcomes that both end in STUCK and used to be reported
    identically:

      hits > 0, verification failed -- a real result about the bug: subsets DO
        crash, but only on state an earlier probe left behind.
      hits == 0 -- nothing was ever reproduced, which for a bug that demonstrably
        panicked the box during fuzzing means the minimization environment cannot
        reach the driver at all. The measured instance: syz-ring-repro ran without
        the executor_name the config sets, IOBluetoothHCIControllerUserClient
        refused every IOServiceOpen with kIOReturnUnsupported, and four jobs
        burned 25,461 probes concluding "the bug needs accumulated state" when the
        truth was "we never opened a connection".

    Free to compute: the memo is already on disk, so this costs no device run.
    """
    s = read_json(state_json)
    if not s:
        return False
    return not any((s.get("memo") or {}).values())


def run_merge(st):
    """Offline: concatenate + statically reduce the ring buffer into merged.syz.
    No device, so this never reboots; it either succeeds or fails outright."""
    merged = job_dir(st) / "merged.syz"
    cmd = ringrepro_cmd(st, "-merge", str(merged), "-static",
                        "-from", str(st.get("from", -1)), "-to", str(st.get("to", 0)),
                        st["ring_buffer"])
    log("MERGE: %s" % " ".join(cmd))
    rc = run_probe(st, cmd)
    if rc != 0 or not merged.exists():
        die("merge failed (rc=%d); see output above" % rc)
    log("MERGE done -> %s" % merged)
    st["merged"] = str(merged)
    st["stage"] = "MINIMIZE_CONN"
    save_job(st)


def gate_args(st):
    """syz-ring-repro crash-gate flags, when a target signature is known.

    Gating requires the target signature, set either at job creation (--target-sig
    from the coordinator) or by the first reconciled panic. Until then minimize
    runs ungated (any reboot counts) — correct for the very first crash, which is
    what establishes the target. The gate makes syz-ring-repro confirm each later
    reboot against that signature (via crash_fingerprint.py match-since) so a
    second bug firing during a probe cannot misdirect the search.

    A --target-hang job has no signature: it passes -target_hang, and the confirm
    command only serves to name the bug behind a panic a probe ran into.
    """
    dirs = []
    for d in PANIC_DIRS:
        dirs += ["--dir", str(d)]
    confirm = "%s %s match-since %s" % (
        sys.executable, SCRIPT_DIR / "crash_fingerprint.py", " ".join(dirs))
    if st.get("target_hang"):
        return ["-target_hang", "-confirm_cmd", confirm]
    sig = st.get("target_signature")
    if not sig:
        return []
    return ["-target_sig", sig, "-confirm_cmd", confirm]


def _stabilize(culprit, dst):
    """Durably copy syz-ring-repro's ephemeral culprit.syz to a stage-specific file
    and fsync it. Two reasons: the NEXT stage must read a different file than the
    one it writes its own -culprit into (both are `culprit.syz` otherwise, so a
    stage clobbers its own input); and the tool does not fsync `culprit.syz`, so an
    unclean panic-reboot can lose it -- a stage-named, fsync'd copy survives and
    lets the next stage (or an -emit-culprit recovery) proceed. Returns dst's path.
    """
    dst = Path(dst)
    shutil.copyfile(culprit, dst)
    fd = os.open(str(dst), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return str(dst)


def hung_since(state_json, started):
    """The unit (mask or slot) that hung in a run launched at `started`, or None.

    syz-ring-repro records a hang in its checkpoint before exiting non-zero, and
    clears it on the first load after a reboot -- so a hang stamped after this
    run started is this run's.
    """
    s = read_json(state_json) or {}
    if s.get("hanging") and (s.get("hanging_at") or 0) >= started - 2:
        return s["hanging"]
    return None


def hang_budget(st):
    """The reboots a --target-hang or CRASH_RING job may spend (its
    hang_max_reboots)."""
    return st.get("hang_max_reboots") or HANG_MAX_REBOOTS


def ring_hung_since(st, started, files=HANG_RING_STAGE_FILES):
    """The unit that hung in a -hang-ring (or, with CRASH_RING_STAGE_FILES,
    -crash-ring) run launched at `started`, from whichever stage checkpoint
    recorded it, labelled by its stage ("slot:5"), or None."""
    for name in files:
        hung = hung_since(job_dir(st) / name, started)
        if hung:
            return "%s:%s" % (name[:-len("_state.json")].rsplit("_", 1)[-1], hung)
    return None


def take_ring_answer(st, r):
    """Copy what the campaign reads from a -hang-ring/-crash-ring answer (r, the
    tool's -state JSON) into the job."""
    st["ring_result"] = r.get("result")
    st["culprit_format"] = r.get("format")
    st["ring_slot_culprit"] = r.get("slot_culprit")
    # The culprit's last method/trap call, which the campaign benches, and the
    # async calls that make that choice uncertain (ringhang.go benchCall).
    st["bench_call"] = r.get("bench_call")
    st["async_calls"] = r.get("async_calls") or []
    # What the campaign's known-hangs list records for a verified culprit.
    st["calls"] = r.get("calls")
    st["selectors"] = r.get("selectors")
    st["verified_at"] = r.get("verified_at")
    st["verified_boot"] = r.get("verified_boot")


def run_hang_ring(st):
    """Drive syz-ring-repro -hang-ring for this boot (a --target-hang job).

    The tool runs every step it can on this boot and checkpoints each; a probe
    that hangs exits non-zero after recording it, and the job reboots and
    relaunches (handle_hang_found). Its answer is ring_hang.json's "result":

      no-repro       the ring up to the hung program, replayed as fuzzed, did
                     not hang: STUCK no-repro (the campaign benches the program
                     as before).
      verified       DONE with the minimized culprit (a .syz, or a multi-slot
                     file whose sections run as separate programs).
      unverified     it hung during the search but not again on its own:
                     STUCK unverified, the culprit kept as a lead.
    """
    state_json = job_dir(st) / HANG_RING_STATE
    culprit = job_dir(st) / "culprit.syz"
    cmd = ringrepro_cmd(st, "-hang-ring", "-state", str(state_json), "-culprit", str(culprit),
                        *gate_args(st), st["ring_buffer"])
    log("%s: %s" % (HANG_RING, " ".join(cmd)))
    started = time.time()
    rc = run_probe(st, cmd)
    reconcile_panics(st)
    if rc != 0:
        hung = ring_hung_since(st, started)
        if hung:
            handle_hang_found(st, HANG_RING, hung)
            return
        log("%s: syz-ring-repro exited %d (not complete this boot); will resume" % (HANG_RING, rc))
        return
    r = read_json(state_json) or {}
    result = r.get("result")
    if not result:
        log("%s: no answer yet; will resume" % HANG_RING)
        return
    take_ring_answer(st, r)
    if result == "no-repro":
        st["stage"] = STUCK
        st["stuck_at"] = HANG_RING
        st["stuck_kind"] = "no-repro"
        st["stuck_reason"] = (
            "the ring up to the program that wedged the executor (%d slot(s)), replayed "
            "as fuzzed in one executor, did not hang: the hang needs state from before "
            "the ring, or does not reproduce. Nothing minimized to bench."
            % len(r.get("slots") or []))
    elif result == "verified" and r.get("culprit") and Path(r["culprit"]).exists():
        st["final_culprit"] = _stabilize(r["culprit"], job_dir(st) / "final_culprit.syz")
        st["stage"] = "DONE"
    elif result == "unverified" and r.get("culprit") and Path(r["culprit"]).exists():
        st["conn_culprit"] = _stabilize(r["culprit"], job_dir(st) / "hang_lead.syz")
        st["stage"] = STUCK
        st["stuck_at"] = HANG_RING
        st["stuck_kind"] = "unverified"
        st["stuck_reason"] = (
            "a culprit hung during the search but not again on its own; it is kept "
            "as a lead (%s, via %s)." % (r.get("format"), r.get("via")))
    else:
        log("%s: result %r without a culprit file; will resume" % (HANG_RING, result))
        return
    save_job(st)
    if st["stage"] == STUCK:
        log("%s: STUCK -- %s" % (HANG_RING, st["stuck_reason"]))
    else:
        log("%s done -> %s (%s)" % (HANG_RING, st["final_culprit"], result))


def run_crash_ring(st):
    """Drive syz-ring-repro -crash-ring for this boot (a crash job's one stage).

    The tool runs every step it can on this boot, checkpointing each; a probe
    that reproduces panics the box, which kills this driver too, and the next
    launch resumes. A probe that HANGS is another bug: the tool records it and
    exits non-zero, and handle_crash_ring_hang captures the stack and reboots
    (the tool then counts that probe as not reproducing; the job goes on). Its
    answer is ring_crash.json's "result":

      no-repro       the ring up to the program executing at the panic,
                     replayed as fuzzed, did not crash: STUCK no-repro.
      verified       DONE with the minimized culprit; bench_call is its last
                     method/trap call, the one the campaign benches.
      unverified     it crashed during the search but not again on its own:
                     STUCK unverified, the culprit kept as a lead.
    """
    state_json = job_dir(st) / CRASH_RING_STATE
    culprit = job_dir(st) / "culprit.syz"
    cmd = ringrepro_cmd(st, "-crash-ring", "-state", str(state_json), "-culprit", str(culprit),
                        *gate_args(st), st["ring_buffer"])
    log("%s: %s" % (CRASH_RING, " ".join(cmd)))
    started = time.time()
    rc = run_probe(st, cmd)
    reconcile_panics(st)
    if rc != 0:
        hung = ring_hung_since(st, started, CRASH_RING_STAGE_FILES)
        if hung:
            handle_crash_ring_hang(st, hung)
            return
        log("%s: syz-ring-repro exited %d (not complete this boot); will resume" % (CRASH_RING, rc))
        return
    r = read_json(state_json) or {}
    result = r.get("result")
    if not result:
        log("%s: no answer yet; will resume" % CRASH_RING)
        return
    take_ring_answer(st, r)
    if result == "no-repro":
        st["stage"] = STUCK
        st["stuck_at"] = CRASH_RING
        st["stuck_kind"] = "no-repro"
        st["stuck_reason"] = (
            "the ring up to the program executing at the panic (%d slot(s)), replayed as "
            "fuzzed in one executor, did not crash: the bug needs state from before the "
            "ring, or does not reproduce. Nothing minimized to bench."
            % len(r.get("slots") or []))
    elif result == "verified" and r.get("culprit") and Path(r["culprit"]).exists():
        st["final_culprit"] = _stabilize(r["culprit"], job_dir(st) / "final_culprit.syz")
        st["stage"] = "DONE"
    elif result == "unverified" and r.get("culprit") and Path(r["culprit"]).exists():
        st["conn_culprit"] = _stabilize(r["culprit"], job_dir(st) / "crash_lead.syz")
        st["stage"] = STUCK
        st["stuck_at"] = CRASH_RING
        st["stuck_kind"] = "unverified"
        st["stuck_reason"] = (
            "a culprit crashed the box during the search but not again on its own; it is "
            "kept as a lead (%s, via %s)." % (r.get("format"), r.get("via")))
    else:
        log("%s: result %r without a culprit file; will resume" % (CRASH_RING, result))
        return
    save_job(st)
    if st["stage"] == STUCK:
        log("%s: STUCK -- %s" % (CRASH_RING, st["stuck_reason"]))
    else:
        log("%s done -> %s (%s, bench %s)"
            % (CRASH_RING, st["final_culprit"], result, st.get("bench_call")))


def run_minimize(st, stage, flag, prog_key, out_key, state_name):
    """Drive one on-device minimization stage to completion for this boot.

    syz-ring-repro resumes from its own checkpoint, so re-running after a reboot
    continues where it left off. When it exits 0 AND its checkpoint shows a
    verified culprit, the stage is done and we advance. A reboot mid-run kills
    this process; the launchd agent relaunches us and we re-enter here.
    """
    prog = Path(st[prog_key])
    state_json = job_dir(st) / state_name
    culprit = job_dir(st) / "culprit.syz"
    cmd = ringrepro_cmd(st, flag, "-state", str(state_json),
                        "-culprit", str(culprit), *gate_args(st), str(prog))
    log("%s: %s" % (stage, " ".join(cmd)))
    started = time.time()
    rc = run_probe(st, cmd)
    # Reconcile any panic this run produced (it may have rebooted us on a prior
    # invocation; on this one it returned, but earlier subsets still left logs).
    reconcile_panics(st)
    if rc != 0:
        hung = hung_since(state_json, started)
        if hung and st.get("target_hang"):
            handle_hang_found(st, stage, hung)
            return
        if hung:
            handle_hang(st, stage, hung)
            return
        log("%s: syz-ring-repro exited %d (not complete this boot); will resume"
            % (stage, rc))
        return
    if not stage_verified(state_json):
        if stage_exhausted(state_json):
            if stage == "MINIMIZE_CALLS":
                keep_conn_culprit(st, culprit)
                return
            st[out_key] = _stabilize(culprit, job_dir(st) / ("%s.syz" % out_key))
            if stage_no_repro(state_json) and st.get("target_hang"):
                # Nothing hung, not even the whole program on its own. The ring
                # replay is a crash-hunting detour (a pass that hangs is an
                # obstacle there), and a one-program ring would replay what was
                # just tested; end here and let the campaign fall back.
                st["stage"] = STUCK
                st["stuck_at"] = stage
                st["stuck_kind"] = "no-repro"
                st["stuck_reason"] = (
                    "the program that wedged the executor during fuzzing did not hang "
                    "here, alone or in any subset: the hang needs state from before "
                    "it, or does not reproduce. Nothing minimized to bench.")
                save_job(st)
                log("%s: STUCK -- %s" % (stage, st["stuck_reason"]))
                return
            if stage_no_repro(state_json):
                # Not one subset reproduced. Before concluding anything, replay
                # the ring exactly as it was fuzzed: whether THAT crashes is what
                # separates "merging lost the bug" from "nothing reproduces".
                untestable = len((read_json(state_json) or {}).get("untestable") or [])
                st["conn_untestable"] = untestable
                st["stage"] = REPLAY
                save_job(st)
                log("%s: no subset reproduced%s; replaying the ring as fuzzed"
                    % (stage, " (%d were over the executor's 64-call limit and could "
                               "not run)" % untestable if untestable else ""))
                return
            # Subsets crashed during the search, but the smallest did not crash
            # again on its own. That is a RESULT about the bug -- it needs state an
            # earlier program leaves behind -- not a reason to try again.
            st["stage"] = STUCK
            st["stuck_at"] = stage
            st["stuck_kind"] = "unverified"
            st["stuck_reason"] = (
                "no connection subset reproduces in isolation; the bug needs "
                "accumulated state. The saved culprit is the smallest sequence seen "
                "to crash DURING the search, so treat it as a lead, not a proof.")
            save_job(st)
            log("%s: STUCK -- %s" % (stage, st["stuck_reason"]))
            log("%s: unverified culprit preserved at %s" % (stage, st[out_key]))
            return
        # Exited cleanly but nothing verified: no crashing subset yet. For a real
        # crasher this means it still needs a boot that reproduces; relaunch.
        log("%s: run finished without a verified culprit yet; will resume" % stage)
        return
    # Preserve this stage's result under a durable, stage-specific name so the next
    # stage reads it (not its own live culprit.syz) and it survives a panic-reboot.
    st[out_key] = _stabilize(culprit, job_dir(st) / ("%s.syz" % out_key))
    st["stage"] = STAGES[STAGES.index(stage) + 1]
    save_job(st)
    log("%s done -> %s (verified)" % (stage, st[out_key]))


def keep_conn_culprit(st, culprit):
    """MINIMIZE_CALLS ended without a verified call subset: finish on the
    connection culprit, which MINIMIZE_CONN already verified.

    Ending STUCK here threw a proven reproducer away: the job read as
    "unverified", and when the call search had no hits at all, as "no-repro" --
    which the campaign takes to mean the search never reached the driver, so it
    benched nothing and stopped triaging the signature. The call-level candidate
    is kept beside it as a lead.
    """
    if Path(culprit).exists():
        st["call_lead"] = _stabilize(culprit, job_dir(st) / "call_lead.syz")
    st["final_culprit"] = st["conn_culprit"]
    st["calls_reduced"] = False
    st["stage"] = "DONE"
    save_job(st)
    log("MINIMIZE_CALLS: no call subset reproduces on its own; keeping the verified "
        "connection culprit %s as the reproducer%s"
        % (st["conn_culprit"], " (call-level lead: %s)" % st["call_lead"]
           if st.get("call_lead") else ""))


# The calls MINIMIZE_CALLS can drop: the ones that drive an open user client.
# Keep in step with isConnectCall in tools/syz-ring-repro/static.go.
CONNECT_CALL_PREFIXES = ("syz_IOConnectCallMethod", "syz_IOConnectCallAsyncMethod",
                         "syz_IOConnectTrap", "syz_IOConnectSetCFProperties")


def has_connect_calls(prog):
    """True when the program at `prog` has a method, trap or setProperties call. An unreadable
    program counts as having some, so the stage runs and reports the real error."""
    try:
        lines = Path(prog).read_text().splitlines()
    except OSError:
        return True
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # "r0 = name(...)" or "name(...)": the call name is what precedes "(".
        name = line.split("(", 1)[0].split("=")[-1].strip()
        if name.startswith(CONNECT_CALL_PREFIXES):
            return True
    return False


def finish_without_calls(st):
    """The connection culprit is opens and closes only, so there is no call for
    MINIMIZE_CALLS to drop: it is already minimal. Finish on it.

    syz-ring-repro refuses such a program ("no method or trap calls to
    minimize") with the same exit code as an interrupted run, so running the
    stage would be retried boot after boot until the campaign gives up on the
    job as stuck."""
    st["final_culprit"] = st["conn_culprit"]
    st["calls_reduced"] = False
    st["stage"] = "DONE"
    save_job(st)
    log("MINIMIZE_CALLS: the connection culprit %s has no method or trap calls; "
        "nothing to reduce, so it is the reproducer as it stands"
        % st["conn_culprit"])


def run_replay(st):
    """Replay the ring buffer as it was fuzzed, slot by slot, on device.

    Reached only when no subset of the merged program reproduced. syz-ring-repro
    -replay-ring checkpoints the pass in flight, so a pass that panics the box is
    recovered on the next boot, where a second pass verifies it. Its answer ends
    the job: there is no culprit to minimize further either way.
    """
    rstate = job_dir(st) / "replay_state.json"
    ring_out = job_dir(st) / "ring.syz"
    cmd = ringrepro_cmd(st, "-replay-ring", "-state", str(rstate),
                        "-culprit", str(ring_out),
                        "-from", str(st.get("from", -1)), "-to", str(st.get("to", 0)),
                        *gate_args(st), st["ring_buffer"])
    log("%s: %s" % (REPLAY, " ".join(cmd)))
    started = time.time()
    rc = run_probe(st, cmd)
    reconcile_panics(st)
    if rc != 0:
        hung = hung_since(rstate, started)
        if hung:
            handle_hang(st, REPLAY, hung)
            return
        log("%s: syz-ring-repro exited %d; will resume" % (REPLAY, rc))
        return
    r = read_json(rstate) or {}
    result = r.get("result")
    if not result:
        log("%s: no answer yet; will resume" % REPLAY)
        return
    st["replay_result"] = result
    st["replay_crash_slot"] = r.get("crash_slot")
    st["replay_skipped"] = len(r.get("skipped") or [])
    if result in ("verified", "unverified"):
        # The live ring is overwritten as soon as fuzzing resumes, and here it is
        # the only reproducer there is.
        st["ring_copy"] = preserve_ring(st)
    st["stage"] = STUCK
    st["stuck_at"] = REPLAY
    st["stuck_kind"], st["stuck_reason"] = replay_verdict(st)
    save_job(st)
    log("%s: STUCK (%s) -- %s" % (REPLAY, st["stuck_kind"], st["stuck_reason"]))


def replay_verdict(st):
    """(stuck_kind, stuck_reason) for a finished ring replay."""
    result = st.get("replay_result")
    slot = st.get("replay_crash_slot") or "?"
    notes = []
    if st.get("conn_untestable"):
        notes.append("%d connection subset(s) were over the executor's 64-call limit "
                     "and could not be tested" % st["conn_untestable"])
    if st.get("replay_skipped"):
        notes.append("%d ring slot(s) were over that limit and did not run"
                     % st["replay_skipped"])
    tail = (" Note: %s." % "; ".join(notes)) if notes else ""
    if result == "verified":
        return "ring-only", (
            "no subset of the merged program reproduced, but the ring replayed as "
            "fuzzed crashed twice (first at %s). Merging -- one process, connections "
            "kept alive across program boundaries, calls dropped by the static pass -- "
            "loses what the bug needs. The reproducer is the ring itself, kept at %s."
            % (slot, st.get("ring_copy")) + tail)
    if result == "unverified":
        return "ring-unverified", (
            "no subset of the merged program reproduced; the ring replayed as fuzzed "
            "crashed once (at %s) but not on the second pass. A lead, not a proof; "
            "the ring is kept at %s." % (slot, st.get("ring_copy")) + tail)
    if result == "other":
        return "ring-other", (
            "no subset of the merged program reproduced, and replaying the ring "
            "panicked the box with a DIFFERENT bug; the target never reproduced." + tail)
    return "no-repro", (
        "NOT one subset reproduced, and the ring replayed exactly as fuzzed did not "
        "crash either: the crash does not reproduce from what the ring recorded. "
        "Either this environment differs from the fuzzing run -- check the job "
        "carries the config's executor_name, kext_id, kcov_device and sandbox; a "
        "missing executor_name makes every IOServiceOpen return "
        "kIOReturnUnsupported -- or the bug needs state from before the ring's "
        "window. Nothing here is worth benching." + tail)


def copy_ring(src, dst):
    """Copy a ring buffer -- its slot_*.syz and the executing marker -- to dst,
    replacing whatever a previous job left there. Returns dst. A ring that IS
    dst (a job re-created from its own copy) is left as it is."""
    src, dst = Path(src), Path(dst)
    if src.resolve() == dst.resolve():
        return dst
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)
    for p in sorted(src.glob("slot_*.syz")):
        shutil.copy2(p, dst / p.name)
    if (src / "executing").exists():
        shutil.copy2(src / "executing", dst / "executing")
    return dst


def preserve_ring(st):
    """Copy the ring buffer into the job, so the reproducer outlives fuzzing."""
    dst = job_dir(st) / "ring"
    try:
        dst.mkdir(parents=True, exist_ok=True)
        for p in Path(st["ring_buffer"]).glob("slot_*.syz"):
            shutil.copy2(p, dst / p.name)
    except OSError as e:
        log("could not preserve the ring buffer: %s" % e)
        return None
    return str(dst)


def job_executor_pids(st):
    """Pids of this job's executors. diagnose-hang's own search matches on
    syz-executor's path, which misses the renamed copy -executor_name runs."""
    try:
        out = subprocess.run(["/bin/ps", "-Ao", "pid,command"], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True, timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    name = (st.get("flags") or {}).get("executor_name")
    pids = []
    for line in (out or "").splitlines()[1:]:
        pid_s, _, cmd = line.strip().partition(" ")
        exe = cmd.split(" ", 1)[0]
        if exe == st.get("executor") or (name and os.path.basename(exe) == name):
            try:
                pids.append(int(pid_s))
            except ValueError:
                pass
    return pids


def diagnose_hang(st, n):
    """Capture the wedged executor's stack (sample + spindump). Best-effort: the
    reboot that follows destroys the evidence, so this is the only chance."""
    out = job_dir(st) / "hangs" / ("%d" % n)
    pids = job_executor_pids(st)
    cmd = [sys.executable, str(SESSION), "diagnose-hang", "--out", str(out)]
    cmd += [str(p) for p in pids]
    log("hang: capturing the wedged executor's stack -> %s" % out)
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, timeout=180)
        for line in (p.stdout or "").splitlines():
            if line.strip():
                log("  %s" % line.rstrip())
    except (OSError, subprocess.SubprocessError) as e:
        log("hang: diagnose-hang failed: %s" % e)
    return str(out)


def handle_hang(st, where, unit):
    """A program never returned: record it, capture the stack, and reboot.

    Without a reboot nothing can run -- the wedged executor holds the coverage
    device -- and every relaunch on the same boot fails the same way. That used
    to spend a campaign's whole triage budget (40 advances) on one hang.
    """
    hangs = st.setdefault("hangs", [])
    n = len(hangs) + 1
    hangs.append({"at": now_iso(), "where": where, "unit": unit,
                  "diagnosis": diagnose_hang(st, n)})
    log("%s: HANG %d of %d on %s" % (where, n, MAX_HANGS, unit))
    if n >= MAX_HANGS:
        prog = job_dir(st) / "hang.syz"
        st["hang_culprit"] = (_stabilize(prog, job_dir(st) / "hang_culprit.syz")
                              if prog.exists() else None)
        st["stage"] = STUCK
        st["stuck_at"] = where
        st["stuck_kind"] = "hang"
        st["stuck_reason"] = (
            "the job hung %d times (last on %s): the program wedges a kernel thread "
            "without panicking, so the panic being minimized cannot be reached past "
            "it. The hung program is kept at %s; the stacks are under %s."
            % (n, unit, st["hang_culprit"], job_dir(st) / "hangs"))
        log("%s: STUCK -- %s" % (where, st["stuck_reason"]))
    save_job(st)
    request_reboot(st)


def count_calls(path):
    """Calls in a .syz program: its non-blank, non-comment lines. None if unreadable."""
    try:
        lines = Path(path).read_text().splitlines()
    except OSError:
        return None
    return sum(1 for ln in lines if ln.strip() and not ln.lstrip().startswith("#"))


def handle_hang_found(st, where, unit):
    """A --target-hang job's probe hung: a positive, the result being searched for.

    syz-ring-repro has already memoized the subset as reproducing (or, during a
    re-check, as verified) and exited. What is left is what any hang needs --
    capture the stack, reboot to free the device the wedged executor holds --
    but it does NOT count toward MAX_HANGS: the job's bound is HANG_MAX_REBOOTS.
    Each hung program is kept, so a job stopped by that bound can still hand
    over the smallest program it saw hang.
    """
    hangs = st.setdefault("hangs", [])
    n = len(hangs) + 1
    rec = {"at": now_iso(), "where": where, "unit": unit, "found": True,
           "diagnosis": diagnose_hang(st, n)}
    prog = job_dir(st) / "hang.syz"
    if prog.exists():
        (job_dir(st) / "hangs").mkdir(parents=True, exist_ok=True)
        rec["program"] = _stabilize(prog, job_dir(st) / "hangs" / ("%d.syz" % n))
        rec["calls"] = count_calls(rec["program"])
    hangs.append(rec)
    log("%s: subset %s HUNG -- it reproduces (%d call(s)); rebooting to continue "
        "(%d of at most %d reboots spent)"
        % (where, unit, rec.get("calls") or 0, reboots_spent(st), hang_budget(st)))
    save_job(st)
    request_reboot(st)


def handle_crash_ring_hang(st, unit):
    """A CRASH_RING probe hung: ANOTHER bug, not the panic being minimized.

    What any hang needs -- capture the stack, reboot to free the device -- and
    nothing more: syz-ring-repro records the subset as not reproducing on its
    next launch and the search goes on, so the hang does not end the job
    (unlike MAX_HANGS in the merge pipeline). It costs one reboot of the job's
    budget. The hung program is kept under hangs/ as evidence of that bug."""
    hangs = st.setdefault("hangs", [])
    n = len(hangs) + 1
    rec = {"at": now_iso(), "where": CRASH_RING, "unit": unit, "other": True,
           "diagnosis": diagnose_hang(st, n)}
    prog = job_dir(st) / "hang.syz"
    if prog.exists():
        (job_dir(st) / "hangs").mkdir(parents=True, exist_ok=True)
        rec["program"] = _stabilize(prog, job_dir(st) / "hangs" / ("%d.syz" % n))
        rec["calls"] = count_calls(rec["program"])
    hangs.append(rec)
    log("%s: subset %s HUNG -- another bug, not the panic being minimized; rebooting, after "
        "which the search counts it as not reproducing and goes on (%d of at most %d "
        "reboots spent)" % (CRASH_RING, unit, reboots_spent(st), hang_budget(st)))
    save_job(st)
    request_reboot(st)


def reboots_spent(st):
    """Reboots a job has run across: the distinct boots it ran on, less the first."""
    return max(0, len(st.get("boots") or []) - 1)


def note_boot(st):
    """Record the boot this launch runs on, once. Boot epochs are compared with
    slack: macOS derives kern.boottime from wall clock minus uptime, so NTP moves
    it by a second or so within one boot."""
    boot = bootinfo.boot_epoch()
    if not boot:
        return False
    boots = st.setdefault("boots", [])
    if boots and abs(boot - boots[-1]) <= 5:
        return False
    boots.append(boot)
    return True


def smallest_hang(st):
    """The smallest program this job saw hang (fewest calls), or None."""
    best = None
    for h in st.get("hangs") or []:
        prog = h.get("program")
        if not (prog and Path(prog).exists()):
            continue
        calls = h.get("calls") if h.get("calls") is not None else float("inf")
        if best is None or calls < best[0]:
            best = (calls, prog)
    return best[1] if best else None


def stop_hang_budget(st):
    """A --target-hang job spent HANG_MAX_REBOOTS: end it STUCK ("hang-budget")
    with the smallest program it saw hang, the best result there is."""
    st["hang_culprit"] = smallest_hang(st)
    st["stuck_at"] = st["stage"]
    st["stage"] = STUCK
    st["stuck_kind"] = "hang-budget"
    st["stuck_reason"] = (
        "minimizing the hang spent its budget of %d reboots before converging. The "
        "smallest program seen to hang is kept at %s; it is a lead (it hung, but is "
        "not shown minimal or re-checked alone)."
        % (hang_budget(st), st["hang_culprit"]))
    save_job(st)
    log("%s: STUCK -- %s" % (st["stuck_at"], st["stuck_reason"]))


def stop_crash_budget(st):
    """A CRASH_RING job spent its reboot budget: end it STUCK ("crash-budget").
    Nothing verified, so nothing to bench; the campaign treats the signature
    as exhausted (its recurrences bench a lead)."""
    st["stuck_at"] = st["stage"]
    st["stage"] = STUCK
    st["stuck_kind"] = "crash-budget"
    st["stuck_reason"] = (
        "minimizing the crash spent its budget of %d reboots (panics, the verification "
        "and %d hang(s)) before converging. Nothing verified to bench."
        % (hang_budget(st), len(st.get("hangs") or [])))
    save_job(st)
    log("%s: STUCK -- %s" % (st["stuck_at"], st["stuck_reason"]))


def is_crash_ring(st):
    """True for a crash job on the CRASH_RING stage (not --merge-pipeline, not
    made before CRASH_RING existed): the field is set by `new`."""
    return bool((st or {}).get("crash_ring"))


def request_reboot(st):
    """Reboot to free the coverage device, when the run was allowed to.

    Records needs_reboot when it cannot, so the campaign halts with the reason
    instead of retrying on a device nothing can open."""
    if not REBOOT_ON_HANG:
        log("hang: the box must be REBOOTED before anything else can run "
            "(triage run --reboot-on-hang does it automatically)")
        return
    log("hang: rebooting to free the coverage device: %s" % " ".join(REBOOT_CMD))
    try:
        p = subprocess.run(REBOOT_CMD, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, timeout=30)
        rc, out = p.returncode, (p.stdout or "").strip()
    except (OSError, subprocess.SubprocessError) as e:
        rc, out = 1, str(e)
    if rc == 0:
        # The shutdown is under way; do not let the caller start more work.
        time.sleep(REBOOT_GRACE)
        out = "the reboot was accepted but the box was still up %ds later" % REBOOT_GRACE
    st["needs_reboot"] = {"at": time.time(), "why": "%s (%s)" % (out or "rc=%d" % rc,
                                                                  " ".join(REBOOT_CMD))}
    save_job(st)
    log("hang: could not reboot: %s" % st["needs_reboot"]["why"])


REBOOT_GRACE = 300
# Set by `run --reboot-on-hang` (the campaign passes it). Never stored in the job:
# a later hand-run of the same job must not reboot the box unasked.
REBOOT_ON_HANG = False


def prune_exec_scratch(st):
    """Remove the executor scratch a finished job leaves behind. Returns a count.

    Every minimization probe spawns an executor, and executor/common.h creates a
    ./syzkaller.XXXXXX directory under its cwd -- which exec_dir() deliberately
    points at the job dir, since the shared tree root is not writable by the
    fuzzing user. Nothing ever removed them, so a job that ran 137k probes left
    137k empty directories behind. They cost no space, but they dominate every
    later tree walk: they were 92% of the published tree's 444k files, and
    sync-fuzz-run.sh chmods that tree on every publish.

    Only *empty* syzkaller.* directories are removed, so a probe that somehow
    left a file behind keeps both the file and its directory. Best-effort by
    design: the job has reached a terminal stage either way, and failing to tidy
    is not a reason to report the triage as failed.
    """
    d = job_dir(st) / "exec"
    if not d.is_dir():
        return 0
    n = 0
    for p in d.glob("syzkaller.*"):
        try:
            p.rmdir()            # refuses on a non-empty dir, which is the point
            n += 1
        except OSError:
            pass
    return n


# --- the orchestrator --------------------------------------------------------
def collect_other_bugs(st):
    """Record the programs syz-ring-repro saved for OTHER bugs (other_<sig>.syz):
    subsets the crash gate saw panic the box with a signature that is not the
    target. They are not part of this job's answer, but each is the best
    evidence there is for its own bug -- the campaign files and triages them."""
    found = st.setdefault("other_bugs", {})
    changed = False
    for p in sorted(job_dir(st).glob("other_*.syz")):
        sig = p.stem[len("other_"):]
        if sig and sig not in found:
            found[sig] = {"program": str(p), "at": now_iso(), "stage": st.get("stage")}
            log("second bug %s: its crashing program is saved at %s" % (sig, p))
            changed = True
    if changed:
        save_job(st)


def advance(st):
    """Do one boot's worth of work: reconcile panics, run the current stage."""
    reconcile_panics(st)
    collect_other_bugs(st)
    stage = st["stage"]
    if stage == "MERGE":
        run_merge(st)
    elif stage == "MINIMIZE_CONN":
        run_minimize(st, "MINIMIZE_CONN", "-minimize-conn",
                     "merged", "conn_culprit", "conn_state.json")
    elif stage == "MINIMIZE_CALLS":
        if not has_connect_calls(st["conn_culprit"]):
            finish_without_calls(st)
            return
        run_minimize(st, "MINIMIZE_CALLS", "-minimize-calls",
                     "conn_culprit", "final_culprit", "call_state.json")
    elif stage == REPLAY:
        run_replay(st)
    elif stage == HANG_RING:
        run_hang_ring(st)
    elif stage == CRASH_RING:
        run_crash_ring(st)
    elif stage in TERMINAL:
        return
    else:
        die("unknown stage: %s" % stage)


def cmd_run(name, reboot_on_hang=False):
    """One launch of the driver: advance until DONE or a reboot kills us."""
    global REBOOT_ON_HANG
    REBOOT_ON_HANG = reboot_on_hang
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    st = load_job(name)
    # A reboot the job asked for has happened: the device is free again.
    need = st.get("needs_reboot")
    boot = bootinfo.boot_epoch()
    if need and boot and boot > need.get("at", 0):
        st.pop("needs_reboot")
        save_job(st)
    elif need:
        log("%s: waiting for a reboot (a hung executor holds the coverage device): %s"
            % (name, need.get("why")))
        return
    # A hang job and a crash-ring job are bounded in reboots: each positive is one.
    if (st.get("target_hang") or is_crash_ring(st)) and st["stage"] not in TERMINAL:
        if note_boot(st):
            save_job(st)
        if reboots_spent(st) >= hang_budget(st):
            if is_crash_ring(st):
                stop_crash_budget(st)
            else:
                stop_hang_budget(st)
    if st["stage"] in TERMINAL:
        log("%s already %s: %s" % (name, st["stage"], result_path(st) or "?"))
        if st["stage"] == STUCK:
            log("  %s" % st.get("stuck_reason", ""))
        pruned = prune_exec_scratch(st)
        if pruned:
            log("  pruned %d executor scratch dir(s)" % pruned)
        return
    log("triage %s: stage=%s dir=%s" % (name, st["stage"], st["dir"]))
    # Advance repeatedly within this boot: offline stages (MERGE) fall straight
    # through, and a device stage that finishes without rebooting lets the next
    # begin immediately. A reboot simply kills us mid-loop; relaunch resumes.
    last = None
    while st["stage"] not in TERMINAL and st["stage"] != last:
        last = st["stage"]
        advance(st)
        st = load_job(name)          # advance persisted; reload the fresh state
    # The stage run that just returned may have saved another bug's program.
    collect_other_bugs(st)
    pruned = prune_exec_scratch(st)
    if pruned:
        log("triage %s: pruned %d executor scratch dir(s)" % (name, pruned))
    if st["stage"] == STUCK:
        log("triage %s STUCK (%s) at %s -> %s"
            % (name, st.get("stuck_kind"), st.get("stuck_at"), result_path(st)))
        log("  %s" % st.get("stuck_reason", ""))
        _print_summary(st)
        return
    if st["stage"] == "DONE":
        log("triage %s COMPLETE -> %s" % (name, st.get("final_culprit")))
        _print_summary(st)


def result_path(st):
    """What a finished job leaves behind: its reproducer, lead or evidence."""
    kind = st.get("stuck_kind") if st.get("stage") == STUCK else None
    if kind in ("hang", "hang-budget"):
        return st.get("hang_culprit")
    if kind in ("ring-only", "ring-unverified"):
        return st.get("ring_copy")
    if kind in ("no-repro", "ring-other", "crash-budget"):
        return None
    return st.get("final_culprit") or st.get("conn_culprit")


STAGE_CHECKPOINTS = {"MINIMIZE_CONN": ("conn_state.json", "connection"),
                     "MINIMIZE_CALLS": ("call_state.json", "call")}


def progress(st):
    """Where a job is, read from its checkpoints (no device): what the stage is
    doing, how far it has got, and what it has run into along the way."""
    st = st or {}
    incs = st.get("incidents") or []
    p = {"stage": st.get("stage"), "panics": len(incs),
         "other_panics": sum(1 for i in incs if i.get("other")),
         "hangs": len(st.get("hangs") or []),
         "other_bugs": sorted((st.get("other_bugs") or {}))}
    stage = st.get("stage")
    if stage in STAGE_CHECKPOINTS and st.get("dir"):
        name, unit = STAGE_CHECKPOINTS[stage]
        ck = read_json(job_dir(st) / name) or {}
        memo = ck.get("memo") or {}
        pending = ck.get("verifying") or ck.get("attempting")
        try:
            size = bin(int(pending, 16)).count("1") if pending else None
        except ValueError:
            size = None
        p.update(unit=unit, units=ck.get("n_units"), tested=len(memo),
                 hits=sum(1 for v in memo.values() if v),
                 untestable=len(ck.get("untestable") or []),
                 pending_size=size, verifying=bool(ck.get("verifying")))
    elif stage in (HANG_RING, CRASH_RING) and st.get("dir"):
        state, prefix = ((HANG_RING_STATE, "") if stage == HANG_RING
                         else (CRASH_RING_STATE, "crash_"))
        ring = read_json(job_dir(st) / state) or {}
        step = ring.get("step") or "slots"
        name, unit = {"slots": ("slot_state.json", "slot"),
                      "verify-slots": ("slot_state.json", "slot"),
                      "merged": ("merged_state.json", "call"),
                      "xcall": ("xcall_state.json", "call")}.get(step, ("slot_state.json", "slot"))
        ck = read_json(job_dir(st) / (prefix + name)) or {}
        memo = ck.get("memo") or {}
        pending = ck.get("verifying") or ck.get("attempting")
        try:
            size = bin(int(pending, 16)).count("1") if pending else None
        except ValueError:
            size = None
        p.update(step=step, unit=unit, units=ck.get("n_units"), tested=len(memo),
                 hits=sum(1 for v in memo.values() if v),
                 untestable=len(ck.get("untestable") or []),
                 pending_size=size, verifying=bool(ck.get("verifying")))
    elif stage == REPLAY and st.get("dir"):
        ck = read_json(job_dir(st) / "replay_state.json") or {}
        p.update(replay_pass=ck.get("pending") or ("verify" if ck.get("crash_slot") else "replay"),
                 slot=ck.get("pending_slot"), slots=ck.get("slots"),
                 crash_slot=ck.get("crash_slot"))
    return p


def progress_line(p):
    """One line of progress(), for status displays."""
    parts = [p.get("stage") or "?"]
    if p.get("step"):
        parts.append("step %s" % p["step"])
    if p.get("unit"):
        parts.append("%d %s subset(s) tested of %s %ss, %d crashed"
                     % (p["tested"], p["unit"], p.get("units") or "?", p["unit"], p["hits"]))
        if p.get("pending_size"):
            parts.append("%s a %d-%s subset" % ("re-checking" if p["verifying"] else "testing",
                                                p["pending_size"], p["unit"]))
        if p.get("untestable"):
            parts.append("%d over the 64-call limit" % p["untestable"])
    elif "replay_pass" in p:
        parts.append("%s pass%s of %s slots" % (
            p["replay_pass"], " at %s" % p["slot"] if p.get("slot") else "",
            p.get("slots") or "?"))
    parts.append("%d panic(s)" % p["panics"])
    if p.get("other_panics"):
        parts.append("%d from OTHER bugs (%s)" % (p["other_panics"],
                                                   ", ".join(p["other_bugs"]) or "?"))
    if p.get("hangs"):
        parts.append("%d hang(s)" % p["hangs"])
    return "; ".join(parts)


def _print_summary(st):
    sigs = cf.load_store(job_dir(st) / "signatures.json").get("signatures", {})
    print("\n== triage %s ==" % st["name"])
    if st.get("campaign") or st.get("config"):
        print("found by         : campaign %s, config %s (fuzzed kext %s)"
              % (st.get("campaign") or "-", st.get("config") or "-",
                 st.get("fuzzed_kext") or "?"))
    if st.get("stage") not in TERMINAL:
        print("progress         : %s" % progress_line(progress(st)))
    print("result           : %s" % (result_path(st) or "(none)"))
    if st.get("stage") == STUCK:
        print("stuck            : %s at %s" % (st.get("stuck_kind"), st.get("stuck_at")))
    if st.get("calls_reduced") is False:
        print("note             : calls not reduced; the verified connection culprit "
              "is the reproducer (call lead: %s)" % (st.get("call_lead") or "-"))
    if st.get("hangs"):
        print("hangs            : %d (stacks under %s)"
              % (len(st["hangs"]), job_dir(st) / "hangs"))
    if st.get("target_hang"):
        print("target           : a hang (%d of %d reboots spent)"
              % (reboots_spent(st), hang_budget(st)))
    else:
        print("target signature : %s" % st.get("target_signature", "(none)"))
    if is_crash_ring(st):
        print("pipeline         : %s (%d of %d reboots spent)"
              % (CRASH_RING, reboots_spent(st), hang_budget(st)))
    print("distinct crashes : %d" % len(sigs))
    for sig, rec in sigs.items():
        mark = " <- target" if sig == st.get("target_signature") else ""
        print("  %s  x%-3d %s  %s%s"
              % (sig, rec.get("count", 0), rec.get("crashing_kext") or "?",
                 rec.get("title") or "?", mark))


# --- job authoring + inspection ----------------------------------------------
def cmd_new(name, ring_buffer, executor, ringrepro, kcov_device, kext_id,
            sandbox, max_k, os_name, arch, from_off, to_off, force,
            target_sig=None, executor_name=None, campaign=None, config=None,
            fuzzed_kext=None, job_dir_arg=None, target_hang=False,
            hang_max_reboots=None, merge_pipeline=False):
    # With --dir the job lives at <job-dir> with its state in <job-dir>/job.json,
    # so the job (and the item that owns it) is self-contained and nothing needs
    # a unique name. Without it, exactly today's layout: dir triage/<name>, state
    # under .state/. Either way we record the state's absolute path for uniformity.
    if job_dir_arg:
        jdir = Path(job_dir_arg).expanduser().resolve()
        sp = jdir / "job.json"
    else:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        jdir = (TRIAGE_ROOT / name).resolve()
        sp = state_path(name).resolve()
    if target_hang and target_sig:
        die("--target-hang and --target-sig are exclusive: a hang has no panic signature")
    if target_hang and merge_pipeline:
        die("--merge-pipeline is a crash path; a --target-hang job runs HANG_RING")
    if sp.exists() and not force:
        die("triage job %s already exists (use --force to overwrite)" % name)
    ring = Path(ring_buffer).expanduser().resolve()
    if not ring.exists():
        die("ring buffer not found: %s" % ring)
    jdir.mkdir(parents=True, exist_ok=True)
    # A crash job runs CRASH_RING unless asked for the old merge pipeline. It
    # works on its own copy of the ring: the campaign hands it the session's
    # live ring_buffer, which fuzzing overwrites as soon as it resumes.
    crash_ring = not target_hang and not merge_pipeline
    source = None
    if crash_ring:
        source, ring = ring, copy_ring(ring, jdir / "ring_buffer")

    flags = {}
    if os_name:
        flags["os"] = os_name
    if arch:
        flags["arch"] = arch
    if kcov_device:
        flags["kcov_device"] = kcov_device
    if kext_id is not None:
        flags["kext_id"] = kext_id
    if sandbox:
        flags["sandbox"] = sandbox
    # The process name the driver expects. Without it a name-gated user client
    # refuses every open and the whole search is a no-op -- see stage_no_repro.
    if executor_name:
        flags["executor_name"] = executor_name
    if max_k is not None:
        flags["max_k"] = max_k

    st = {
        "name": name,
        "dir": str(jdir),
        # Where this job's state file lives, absolute. save_job writes back here;
        # load_job reaches it by dir or file path. Recorded for every job so the
        # legacy and path-addressed cases are handled the same way everywhere.
        "state_path": str(sp),
        "ring_buffer": str(ring),
        # The ring the copy was taken from (CRASH_RING), for provenance.
        "ring_source": str(source) if source else None,
        "ringrepro": str(Path(ringrepro).expanduser().resolve()),
        "executor": str(Path(executor).expanduser().resolve()),
        "flags": flags,
        "from": from_off,
        "to": to_off,
        # A hang job minimizes over the ring (HANG_RING), and so does a crash job
        # (CRASH_RING); --merge-pipeline merges the whole ring instead.
        "stage": HANG_RING if target_hang else CRASH_RING if crash_ring else "MERGE",
        "crash_ring": crash_ring,
        "merge_pipeline": bool(merge_pipeline),
        "panic_watermark": time.time(),   # ignore panics from before the job
        # A caller (the coordinator) can pin the target signature up front so the
        # crash gate is active from the first subset; otherwise the first
        # reconciled panic sets it.
        "target_signature": target_sig,
        # Minimize toward a hang instead of a panic (syz-ring-repro -hang-ring).
        "target_hang": bool(target_hang),
        # This job's reboot budget (a hang job's, and a crash-ring job's).
        "hang_max_reboots": hang_max_reboots or (HANG_MAX_REBOOTS if target_hang or crash_ring
                                                 else None),
        # Provenance: which campaign and config found the bug, and which kext
        # that config fuzzes -- the kext_id flag alone does not say.
        "campaign": campaign, "config": config, "fuzzed_kext": fuzzed_kext,
        "incidents": [],
        "created_at": now_iso(),
    }
    save_job(st)
    log("created triage job %s (stage %s) at %s" % (name, st["stage"], jdir))
    # A path-addressed job is addressed by its dir on the CLI, a legacy one by name.
    ident = job_ident(st)
    print("  run it:     scripts/triage.py run %s" % ident)
    print("  autonomous: sudo scripts/triage.py install %s" % ident)


def cmd_status(name):
    st = load_job(name)
    print("job     : %s" % st["name"])
    print("stage   : %s" % st["stage"])
    print("dir     : %s" % st["dir"])
    print("ring    : %s" % st["ring_buffer"])
    if st.get("ring_source"):
        print("  (copy): of %s" % st["ring_source"])
    for k in ("merged", "conn_culprit", "final_culprit"):
        if st.get(k):
            print("%-8s: %s" % (k, st[k]))
    _print_summary(st)


def _list_repro(st):
    """A finished job's worth: its reproducer, and whether it is proven."""
    if st.get("stage") == "DONE":
        return "verified" if st.get("calls_reduced", True) else "verified(conn)"
    if st.get("stage") == STUCK:
        return "STUCK:%s" % (st.get("stuck_kind") or "?")
    return "-"


def _list_row(st, path="-"):
    return (st.get("name", "?"), path, st.get("stage", "?"), _list_repro(st),
            st.get("target_signature") or ("hang" if st.get("target_hang") else "-"),
            len(st.get("incidents", [])))


def cmd_list():
    # Two homes to scan: legacy jobs keyed by name under STATE_DIR, and
    # path-addressed jobs that live inside their campaign item, one job.json per
    # job under the per-item layout (campaigns/<name>/<config>/<item>/triage/t<N>/).
    rows = []
    if STATE_DIR.is_dir():
        for sf in sorted(STATE_DIR.glob("*.json")):
            st = read_json(sf)
            if st:
                rows.append(_list_row(st))
    for jf in sorted(REPO_ROOT.glob("campaigns/*/*/*/triage/*/job.json")):
        st = read_json(jf)
        if not st:
            continue
        try:
            rel = str(jf.parent.relative_to(REPO_ROOT))
        except ValueError:
            rel = str(jf.parent)
        rows.append(_list_row(st, rel))
    if not rows:
        print("no triage jobs")
        return
    tabulate(rows, ("NAME", "PATH", "STAGE", "REPRO", "TARGET SIG", "PANICS"))


# --- launchd (survive reboots) ----------------------------------------------
def _job_slug(st):
    """A filesystem-safe, collision-free handle for a job's launchd label and log.

    A legacy job's name is globally unique, so it is the slug. A path-addressed
    job's name need not be unique (two campaign items may both call theirs "t3"),
    so its slug folds in a short hash of the state path -- the one thing that IS
    unique -- keeping two jobs' agents and logs from clobbering each other. This
    is the only place that still needs a job to be distinguishable, and it no
    longer relies on the name alone to be so.
    """
    name = st["name"]
    if is_path_addressed(st):
        import hashlib
        h = hashlib.sha1(str(Path(st["state_path"]).resolve()).encode()).hexdigest()[:8]
        return "%s-%s" % (name, h)
    return name


def plist_label(st):
    return "com.syz-triage.%s" % _job_slug(st)


def plist_path(st):
    return LAUNCHD_DIR / ("%s.plist" % plist_label(st))


def launchd_log(st):
    """Where the launchd agent's stdout/stderr lands. A path-addressed job keeps
    it inside its own dir (the job owns everything it produces); a legacy job
    keeps today's STATE_DIR/<name>.launchd.log."""
    if is_path_addressed(st):
        return job_dir(st) / "launchd.log"
    return STATE_DIR / ("%s.launchd.log" % st["name"])


def _plist_xml(st):
    logf = launchd_log(st)
    py = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
    # Pass whatever re-addresses the job after a reboot: its dir for a
    # path-addressed job (absolute, round-trips via load_job), else its name. The
    # relaunch that resumes a crashed boot must land on the same job.
    args = [py, str(SCRIPT_DIR / "triage.py"), "run", job_ident(st)]
    arg_xml = "\n".join("    <string>%s</string>" % a for a in args)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n<dict>\n'
        '  <key>Label</key><string>%s</string>\n'
        '  <key>ProgramArguments</key>\n  <array>\n%s\n  </array>\n'
        '  <key>WorkingDirectory</key><string>%s</string>\n'
        '  <key>RunAtLoad</key><true/>\n'
        '  <key>StandardOutPath</key><string>%s</string>\n'
        '  <key>StandardErrorPath</key><string>%s</string>\n'
        '</dict>\n</plist>\n'
        % (plist_label(st), arg_xml, REPO_ROOT, logf, logf)
    )


def cmd_install(name):
    st = load_job(name)   # validate it exists and learn how it is addressed
    LAUNCHD_DIR.mkdir(parents=True, exist_ok=True)
    path = plist_path(st)
    path.write_text(_plist_xml(st))
    os.chmod(path, 0o644)
    log("wrote %s" % path)
    uid = os.getuid()
    subprocess.run(["launchctl", "bootout", "gui/%d" % uid, str(path)],
                   stderr=subprocess.DEVNULL)
    rc = subprocess.run(["launchctl", "bootstrap", "gui/%d" % uid, str(path)]).returncode
    if rc != 0:
        die("launchctl bootstrap failed (rc=%d)" % rc)
    log("loaded %s -- RunAtLoad; relaunches after each reboot" % plist_label(st))
    print("  logs: %s" % launchd_log(st))
    print("  note: RunAtLoad fires once per boot; that is exactly one relaunch "
          "per crash-reboot, which is what triage needs.")


def cmd_uninstall(name):
    st = load_job(name)   # the job's addressing decides its plist label
    path = plist_path(st)
    uid = os.getuid()
    subprocess.run(["launchctl", "bootout", "gui/%d" % uid, str(path)],
                   stderr=subprocess.DEVNULL)
    if path.exists():
        path.unlink()
        log("removed %s" % path)
    else:
        log("no plist at %s" % path)


# --- cli ---------------------------------------------------------------------
def main():
    p = argparse.ArgumentParser(
        description="autonomous crash-minimization driver over syz-ring-repro",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd")

    n = sub.add_parser("new", help="author a triage job")
    n.add_argument("name")
    n.add_argument("--dir", dest="job_dir", default=None,
                   help="put the job in this dir with its state inside it "
                        "(<dir>/job.json), addressed by path; default is "
                        "triage/<name> with state under .state/")
    n.add_argument("--ring", required=True, help="ring buffer dir (crashing programs)")
    n.add_argument("--executor", default=str(REPO_ROOT / "bin/darwin_arm64/syz-executor"))
    n.add_argument("--executor-name", default=None,
                   help="process name to run the executor under, matching the manager "
                        "config's executor_name (e.g. bluetoothd). Required whenever the "
                        "driver gates its user client on p_comm")
    n.add_argument("--ringrepro", default=str(REPO_ROOT / "bin/darwin_arm64/syz-ring-repro"))
    n.add_argument("--kcov-device", default=None)
    n.add_argument("--kext-id", type=int, default=None)
    n.add_argument("--sandbox", default=None)
    n.add_argument("--max-k", type=int, default=None)
    n.add_argument("--os", dest="os_name", default=None)
    n.add_argument("--arch", default=None)
    n.add_argument("--from", dest="from_off", type=int, default=-1,
                   help="ring range start (offset back from newest); -1 = oldest")
    n.add_argument("--to", dest="to_off", type=int, default=0,
                   help="ring range end (offset back from newest); 0 = newest")
    n.add_argument("--target-sig", dest="target_sig", default=None,
                   help="pin the crash signature to gate minimization on (else the first panic sets it)")
    n.add_argument("--target-hang", dest="target_hang", action="store_true",
                   help="minimize toward a HANG over the ring up to the program that wedged "
                        "(stage HANG_RING, syz-ring-repro -hang-ring): a probe that never returns "
                        "reproduces, each costs a reboot; excludes --target-sig")
    n.add_argument("--hang-max-reboots", dest="hang_max_reboots", type=int, default=None,
                   help="--target-hang and CRASH_RING jobs: reboots the job may spend before it "
                        "ends STUCK hang-budget / crash-budget (default %d)" % HANG_MAX_REBOOTS)
    n.add_argument("--merge-pipeline", dest="merge_pipeline", action="store_true",
                   help="crash job: the old path (MERGE the whole ring into one program, "
                        "MINIMIZE_CONN, MINIMIZE_CALLS) instead of CRASH_RING")
    n.add_argument("--campaign", default=None, help="campaign that found the bug")
    n.add_argument("--config", default=None, help="config id that found the bug")
    n.add_argument("--fuzzed-kext", dest="fuzzed_kext", default=None,
                   help="kext that config fuzzes")
    n.add_argument("--force", action="store_true")

    r = sub.add_parser("run", help="advance the job as far as this boot allows")
    r.add_argument("name")
    r.add_argument("--reboot-on-hang", action="store_true",
                   help="reboot (sudo -n /sbin/shutdown -r now) when a program hangs, "
                        "to free the coverage device the wedged executor holds")
    for cmd, helptext in (("status", "show a job's stage + crash ledger"),
                          ("install", "load a launchd agent (relaunch after reboot)"),
                          ("uninstall", "unload the launchd agent")):
        s = sub.add_parser(cmd, help=helptext)
        s.add_argument("name")
    sub.add_parser("list", help="table of all triage jobs")

    args = p.parse_args()
    if args.cmd == "new":
        cmd_new(args.name, args.ring, args.executor, args.ringrepro,
                args.kcov_device, args.kext_id, args.sandbox, args.max_k,
                args.os_name, args.arch, args.from_off, args.to_off, args.force,
                args.target_sig, executor_name=args.executor_name,
                campaign=args.campaign, config=args.config, fuzzed_kext=args.fuzzed_kext,
                job_dir_arg=args.job_dir, target_hang=args.target_hang,
                hang_max_reboots=args.hang_max_reboots, merge_pipeline=args.merge_pipeline)
    elif args.cmd == "run":
        cmd_run(args.name, reboot_on_hang=args.reboot_on_hang)
    elif args.cmd == "status":
        cmd_status(args.name)
    elif args.cmd == "list":
        cmd_list()
    elif args.cmd == "install":
        cmd_install(args.name)
    elif args.cmd == "uninstall":
        cmd_uninstall(args.name)
    else:
        p.print_help()
        sys.exit(2)


if __name__ == "__main__":
    main()
