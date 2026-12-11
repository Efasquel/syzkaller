#!/usr/bin/env python3
"""Tests for the exclude/include (bench + rotate) step in fuzz-campaign.py.

fuzz-campaign.py has a hyphen, so it is loaded by path rather than imported.
These cover exclude_syscalls (bench: add names to disable_syscalls) and
include_syscalls (rotate a benched syscall back in). The culprit -> name list
translation (syz-ring-repro -emit-json) is exercised by the Go tests.
"""

import contextlib
import importlib.util
import io
import json
import os
import signal
import tempfile
import types
import time
import unittest
from pathlib import Path
from unittest import mock

# Never post a notification or open a Terminal from a test run on the box.
os.environ.setdefault("FUZZ_NO_GUI", "1")


def _load_campaign():
    path = Path(__file__).resolve().parent.parent / "fuzz-campaign.py"
    spec = importlib.util.spec_from_file_location("fuzz_campaign", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fc = _load_campaign()

# No test may write into the real tree's campaigns/ or run/. A test that does not
# patch them itself -- e.g. one calling cmd_resume, which now queues the
# campaign -- wrote campaigns/queue.json there, and sync then published it over
# the box's own queue. Tests that need these dirs still patch their own.
_TREE_GUARD = tempfile.TemporaryDirectory()
# Nor may a test look at this machine's real executors: a cmd_run that found one
# stuck would capture its stack and ask the box to reboot. Tests of the check
# itself call the real function, kept here.
_REAL_EXECUTORS_HOLDING_DEVICE = fc.executors_holding_device
_REAL_SETTLE_AFTER_BOOT = fc.settle_after_boot
_TREE_PATCHES = [mock.patch.object(fc, "CAMPAIGN_DIR", Path(_TREE_GUARD.name) / "campaigns"),
                 mock.patch.object(fc, "RUN_DIR", Path(_TREE_GUARD.name) / "run"),
                 mock.patch.object(fc, "executors_holding_device", lambda grace=0: []),
                 # ... nor read this machine's boot-failure counters and NVRAM
                 mock.patch.object(fc, "settle_after_boot", lambda name, d: None)]


def setUpModule():
    for p in _TREE_PATCHES:
        p.start()


def tearDownModule():
    for p in _TREE_PATCHES:
        p.stop()
    _TREE_GUARD.cleanup()
# Tests that drive cmd_run take the per-campaign lock and read requests; without
# this they would write into the repo's own run/ directory.
fc.RUN_DIR = Path(tempfile.mkdtemp(prefix="fc-run-")) / "run"


def write_cfg(d: Path, cfg: dict) -> Path:
    p = d / "target.cfg"
    p.write_text(json.dumps(cfg, indent=4))
    return p


class ExcludeSyscallsTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_added(self):
        cfg = write_cfg(self.dir, {
            "target": "darwin/arm64",
            "enable_syscalls": ["syz_IOConnectCallMethod$AppleJPEGDriverUserClient_*"],
        })
        added, already = fc.exclude_syscalls(
            ["syz_IOConnectCallMethod$AppleJPEGDriverUserClient_5"], cfg)
        self.assertEqual(added, ["syz_IOConnectCallMethod$AppleJPEGDriverUserClient_5"])
        self.assertEqual(already, [])
        out = json.loads(cfg.read_text())
        self.assertIn("syz_IOConnectCallMethod$AppleJPEGDriverUserClient_5",
                      out["disable_syscalls"])
        # enable_syscalls (incl. its glob) is left untouched.
        self.assertEqual(out["enable_syscalls"],
                         ["syz_IOConnectCallMethod$AppleJPEGDriverUserClient_*"])

    def test_idempotent(self):
        cfg = write_cfg(self.dir, {"target": "darwin/arm64"})
        first, _ = fc.exclude_syscalls(["syz_IOConnectCallMethod$Foo_2"], cfg)
        self.assertEqual(first, ["syz_IOConnectCallMethod$Foo_2"])
        added, already = fc.exclude_syscalls(["syz_IOConnectCallMethod$Foo_2"], cfg)
        self.assertEqual(added, [])
        self.assertEqual(already, ["syz_IOConnectCallMethod$Foo_2"])
        out = json.loads(cfg.read_text())
        self.assertEqual(out["disable_syscalls"].count("syz_IOConnectCallMethod$Foo_2"), 1)

    def test_multiple_names(self):
        cfg = write_cfg(self.dir, {"target": "darwin/arm64"})
        added, _ = fc.exclude_syscalls(["a", "b", "c"], cfg)
        self.assertEqual(added, ["a", "b", "c"])
        self.assertEqual(json.loads(cfg.read_text())["disable_syscalls"], ["a", "b", "c"])

    def test_dry_run_writes_nothing(self):
        cfg = write_cfg(self.dir, {"target": "darwin/arm64"})
        added, _ = fc.exclude_syscalls(["syz_IOConnectCallMethod$Foo_5"], cfg, dry_run=True)
        self.assertEqual(added, ["syz_IOConnectCallMethod$Foo_5"])
        out = json.loads(cfg.read_text())
        self.assertNotIn("disable_syscalls", out)


class IncludeSyscallsTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_removes_named(self):
        cfg = write_cfg(self.dir, {
            "target": "darwin/arm64",
            "disable_syscalls": ["a", "b", "c"],
        })
        removed, absent = fc.include_syscalls(["b"], cfg)
        self.assertEqual(removed, ["b"])
        self.assertEqual(absent, [])
        out = json.loads(cfg.read_text())
        self.assertEqual(out["disable_syscalls"], ["a", "c"])

    def test_absent_reported_not_removed(self):
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "disable_syscalls": ["a"]})
        removed, absent = fc.include_syscalls(["z"], cfg)
        self.assertEqual(removed, [])
        self.assertEqual(absent, ["z"])
        out = json.loads(cfg.read_text())
        self.assertEqual(out["disable_syscalls"], ["a"])

    def test_all_clears_benched_set(self):
        cfg = write_cfg(self.dir, {
            "target": "darwin/arm64",
            "disable_syscalls": ["a", "b"],
        })
        removed, absent = fc.include_syscalls([], cfg, all_=True)
        self.assertEqual(sorted(removed), ["a", "b"])
        out = json.loads(cfg.read_text())
        self.assertEqual(out["disable_syscalls"], [])

    def test_dry_run_writes_nothing(self):
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "disable_syscalls": ["a", "b"]})
        removed, _ = fc.include_syscalls(["a"], cfg, dry_run=True)
        self.assertEqual(removed, ["a"])
        out = json.loads(cfg.read_text())
        self.assertEqual(out["disable_syscalls"], ["a", "b"])

    def test_exclude_then_include_round_trips(self):
        cfg = write_cfg(self.dir, {
            "target": "darwin/arm64",
            "enable_syscalls": ["syz_IOConnectCallMethod$Foo_*"],
        })
        fc.exclude_syscalls(["syz_IOConnectCallMethod$Foo_5"], cfg)
        self.assertIn("syz_IOConnectCallMethod$Foo_5",
                      json.loads(cfg.read_text())["disable_syscalls"])
        removed, _ = fc.include_syscalls(["syz_IOConnectCallMethod$Foo_5"], cfg)
        self.assertEqual(removed, ["syz_IOConnectCallMethod$Foo_5"])
        out = json.loads(cfg.read_text())
        self.assertEqual(out["disable_syscalls"], [])
        # enable_syscalls untouched throughout.
        self.assertEqual(out["enable_syscalls"], ["syz_IOConnectCallMethod$Foo_*"])


class CoordinatorTest(unittest.TestCase):
    """The crash -> triage -> bench -> resume phase logic, with the on-device
    pieces (triage.py, syz-ring-repro) stubbed."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _done_triage(self, s, cfg, culprit, selectors):
        """Drive advance_triage through a DONE job, with the on-device pieces
        stubbed and the quarantine ledger redirected into the test's tmp dir."""
        d = dict(fc.DEFAULTS)
        with mock.patch.object(fc, "STATE_DIR", self.dir / "state"), \
             mock.patch.object(fc, "triage", lambda *a, **k: (0, "")), \
             mock.patch.object(fc, "triage_state",
                               lambda job: {"stage": "DONE", "final_culprit": str(culprit)}), \
             mock.patch.object(fc, "culprit_sequence", lambda c: list(selectors)), \
             mock.patch.object(fc, "save_state", lambda st: None):
            fc.advance_triage(s, d)

    def _triaging_state(self, cfg):
        s = fc.init_state("camp")
        s.update({"status": "running", "phase": "triaging", "triage_job": "camp_t1",
                  "triage_bug_sig": "SIG1", "current_config": str(cfg)})
        return s

    def test_advance_triage_done_confirms_and_benches(self):
        """The coordinator only triages a signature the quarantine has already
        seen once, so the DONE call is the CONFIRMING occurrence: it classifies
        HARD and writes the disabled set into the config."""
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": ["a"]})
        culprit = self.dir / "culprit.syz"
        culprit.write_text("syz_IOConnectCallMethod$Foo_5(0x0)\n")
        s = self._triaging_state(cfg)
        # first occurrence: what quarantine_decide recorded when the crash landed
        with mock.patch.object(fc, "STATE_DIR", self.dir / "state"):
            qs = fc.load_qstate(str(cfg))
            fc.qm.on_crash(qs, "SIG1", None)
            fc.save_qstate(str(cfg), qs)
        self._done_triage(s, cfg, culprit, ["syz_IOConnectCallMethod$Foo_5"])
        self.assertEqual(s["phase"], "fuzzing")
        self.assertIn("SIG1", s["suppressed_sigs"])
        self.assertIsNone(s["triage_job"])
        self.assertEqual(json.loads(cfg.read_text())["disable_syscalls"],
                         ["syz_IOConnectCallMethod$Foo_5"])

    def test_advance_triage_done_on_first_occurrence_benches_nothing(self):
        """The SUSPECT gate: a signature seen for the first time is recorded but
        never benched, so a one-off crash cannot cost a selector its coverage."""
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": ["a"]})
        culprit = self.dir / "culprit.syz"
        culprit.write_text("syz_IOConnectCallMethod$Foo_5(0x0)\n")
        s = self._triaging_state(cfg)
        self._done_triage(s, cfg, culprit, ["syz_IOConnectCallMethod$Foo_5"])
        self.assertEqual(s["phase"], "fuzzing")
        self.assertNotIn("disable_syscalls", json.loads(cfg.read_text()))

    def test_budget_counts_real_elapsed_not_completed_polls(self):
        """A run that panics partway through a poll interval must still count.
        The old accounting credited whole polls only, so on a target that crashes
        every ~40s the budget sat at 0.00h no matter how long the campaign ran."""
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": ["a"]})
        s = fc.init_state("camp")
        s.update({"current_config": str(cfg), "run_active_base": 0.0})
        d = dict(fc.DEFAULTS)
        now = time.time()
        s["run_prep_started"] = now - 45
        fc.record_incident(s, d, "crash",
                           {"run_started_epoch": now - 44, "fuzz_started_epoch": now - 42,
                            "last_activity_epoch": now, "boot_epoch": 1,
                            "panic_evidence": True})
        self.assertAlmostEqual(s["active_seconds"], 42, delta=1)
        first = s["active_seconds"]
        s["run_prep_started"] = now - 12
        fc.record_incident(s, d, "crash",
                           {"run_started_epoch": now - 11, "fuzz_started_epoch": now - 10,
                            "last_activity_epoch": now, "boot_epoch": 1,
                            "panic_evidence": True})
        self.assertAlmostEqual(s["active_seconds"], first + 10, delta=1)   # accumulates

    def test_triage_panics_reach_the_bug_inventory(self):
        """A crash that minimization produced must be catalogued, not left in the
        triage job's ledger where no report ever sees it."""
        panic = self.dir / "panic-full-x.panic"
        panic.write_text("x")
        routed = []
        with mock.patch.object(fc, "PANIC_DIRS", [self.dir]), \
             mock.patch.object(fc, "route_bug_registry",
                               lambda p, *a, **kw: routed.append((p, kw.get("origin")))):
            fc.route_triage_panics(fc.init_state("camp"), {"incidents": [
                {"report": "panic-full-x.panic"},
                {"report": "panic-full-missing.panic"},   # not on disk -> skipped
                {},                                       # no report key -> skipped
            ]}, "camp_t1")
        # Filed as triage-origin: the minimizer caused this panic on purpose, so
        # it is evidence for the bug but must not count as another sighting.
        self.assertEqual(routed, [(str(panic), "triage")])

    def test_halt_is_honoured_in_the_triaging_phase(self):
        """halt writes the state FILE; the loop must re-read it. Otherwise a
        campaign stuck triaging ignores the pause and advance_triage's save_state
        overwrites the halt from stale memory."""
        import json as _json
        camp_dir = self.dir / "campaigns"
        state_dir = camp_dir / ".state"
        state_dir.mkdir(parents=True)
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": ["a"]})
        (camp_dir / "camp.json").write_text(_json.dumps(
            {"name": "camp", "configs": [str(cfg)], "budget_hours": 1}))
        with mock.patch.object(fc, "STATE_DIR", state_dir), \
             mock.patch.object(fc, "CAMPAIGN_DIR", camp_dir):
            s = fc.init_state("camp")
            s.update({"status": "running", "phase": "triaging", "triage_job": "camp_t1"})
            fc.save_state(s)
            fc.cmd_halt("camp")          # what the operator runs
            # cmd_run must exit without advancing: make advancing fatal.
            with mock.patch.object(fc, "advance_triage",
                                   lambda *a: self.fail("advanced while halted")), \
                 mock.patch.object(fc, "reconcile_boot", lambda *a: None):
                fc.cmd_run("camp")
        self.assertEqual(_json.loads((state_dir / "camp.json").read_text())["status"],
                         "halted")

    def test_quarantine_decide_labels_a_confirmation_not_an_escape(self):
        """qm.SUSPECT is a category, qm.SUSPECTED a disposition -- mixing them up
        made every ordinary confirmation log as an ESCAPE."""
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": ["a"]})
        s = {"current_config": str(cfg)}
        lines = []
        with mock.patch.object(fc, "STATE_DIR", self.dir / "state"), \
             mock.patch.object(fc, "log", lines.append):
            qs = fc.load_qstate(str(cfg))
            fc.qm.on_crash(qs, "SIG1", None)          # first sighting -> suspect
            fc.save_qstate(str(cfg), qs)
            self.assertEqual(fc.quarantine_decide(s, "SIG1"), "triage")
        self.assertTrue(any("CONFIRMED" in x for x in lines), lines)
        self.assertFalse(any("ESCAPED" in x for x in lines), lines)

    def test_reconcile_boot_crash_runs_the_coordinator(self):
        """A panic reboots the box, so reconcile_boot -- not supervise -- is how
        nearly every crash is discovered. It must do the same coordinator work,
        or the quarantine never sees a single crash on this target."""
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": ["a"]})
        s = fc.init_state("camp")
        s.update({"session_id": "sess", "current_config": str(cfg)})
        info = {"found": True, "status": "crashed", "pid_alive": False,
                "uncollected": {"run_started": "x"}, "panic_evidence": True,
                "panics": ["/tmp/p.panic"], "run_started_epoch": None}
        seen = {}
        with mock.patch.object(fc, "inspect", lambda sid: info), \
             mock.patch.object(fc, "collect_and_prune", lambda *a: None), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "route_bug_registry",
                               lambda p, *a: seen.setdefault("routed", []).append(p)), \
             mock.patch.object(fc, "latest_panic_signature", lambda st: "SIG9"), \
             mock.patch.object(fc, "quarantine_decide",
                               lambda st, sig: seen.setdefault("decided", sig) and "resume"):
            fc.reconcile_boot(s, dict(fc.DEFAULTS))
        self.assertEqual(seen.get("routed"), ["/tmp/p.panic"])
        self.assertEqual(seen.get("decided"), "SIG9")
        self.assertEqual(s["crashes"], 1)

    def test_reconcile_boot_hang_does_not_run_the_coordinator(self):
        """A hang leaves no panic to fingerprint; it must not reach the quarantine."""
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": ["a"]})
        s = fc.init_state("camp")
        s.update({"session_id": "sess", "current_config": str(cfg)})
        info = {"found": True, "status": "crashed", "pid_alive": False,
                "uncollected": {"run_started": "x"}, "panic_evidence": False,
                "panics": [], "run_started_epoch": None}
        called = []
        with mock.patch.object(fc, "inspect", lambda sid: info), \
             mock.patch.object(fc, "collect_and_prune", lambda *a: None), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "latest_panic_signature",
                               lambda st: called.append("sig") or "SIG9"):
            fc.reconcile_boot(s, dict(fc.DEFAULTS))
        self.assertEqual(called, [])
        self.assertEqual(s["hangs"], 1)

    def test_advance_triage_not_done_waits(self):
        s = fc.init_state("camp")
        s.update({"status": "running", "phase": "triaging", "triage_job": "camp_t1", "triage_boots": 0})
        d = dict(fc.DEFAULTS)
        waited = []
        with mock.patch.object(fc, "triage", lambda *a, **k: (0, "")), \
             mock.patch.object(fc, "triage_state", lambda job: {"stage": "MINIMIZE_CONN"}), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "route_triage_panics", lambda *a, **k: None), \
             mock.patch.object(fc, "wait_for_stop",
                               lambda st, dd, sec: waited.append(sec)):
            fc.advance_triage(s, d)
        # A short, interruptible breather -- not a whole 10-minute poll.
        self.assertEqual(waited, [d["triage_retry_seconds"]])
        self.assertEqual(s["phase"], "triaging")   # still triaging
        self.assertEqual(s["triage_boots"], 1)     # advance counted
        self.assertEqual(s["status"], "running")

    def test_advance_triage_gives_up_and_halts(self):
        s = fc.init_state("camp")
        d = dict(fc.DEFAULTS)
        s.update({"phase": "triaging", "triage_job": "camp_t1",
                  "triage_bug_sig": "SIG1", "triage_boots": d["triage_max_boots"]})
        with mock.patch.object(fc, "triage", lambda *a, **k: (0, "")), \
             mock.patch.object(fc, "save_state", lambda st: None):
            fc.advance_triage(s, d)
        self.assertEqual(s["status"], "halted")
        self.assertIn("triage stuck", s["halt_reason"])

    def test_latest_panic_signature(self):
        rep = self.dir / "boom.panic"
        rep.write_text("panic report")
        s = {"panic_sig_watermark": 0.0}
        with mock.patch.object(fc, "PANIC_DIRS", [self.dir]), \
             mock.patch.object(fc.cf, "fingerprint",
                               lambda path: {"signature": "SIGX"}):
            sig = fc.latest_panic_signature(s)
        self.assertEqual(sig, "SIGX")
        self.assertGreater(s["panic_sig_watermark"], 0.0)

    def test_begin_triage_without_workdir_fails_gracefully(self):
        s = fc.init_state("camp")
        s.update(status="running", phase="fuzzing")      # a started campaign
        s["session_id"] = "sess"
        d = dict(fc.DEFAULTS)
        with mock.patch.object(fc, "inspect", lambda sid: {"found": False}):
            ok = fc.begin_triage(s, d, "SIG1")
        self.assertFalse(ok)
        self.assertEqual(s["phase"], "fuzzing")    # unchanged
        self.assertIsNone(s["triage_job"])


class TriageOutcomeTest(unittest.TestCase):
    """What the campaign does with each way a triage job can end."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": ["a"]})
        self.s = fc.init_state("camp")
        self.s.update({"phase": "triaging", "triage_job": "camp_t1",
                       "triage_bug_sig": "SIG1", "current_config": str(self.cfg)})

        self.saved_jobs = []

    def tearDown(self):
        self._tmp.cleanup()

    def advance(self, st, selectors=("syz_IOConnectCallMethod$Foo_5",), **opts):
        runs = []
        with mock.patch.object(fc, "STATE_DIR", self.dir / "state"), \
             mock.patch.object(fc, "triage", lambda *a, **k: runs.append(a) or (0, "")), \
             mock.patch.object(fc, "triage_state", lambda job: st), \
             mock.patch.object(fc, "route_triage_panics", lambda *a, **k: None), \
             mock.patch.object(fc, "wait_for_stop", lambda *a, **k: None), \
             mock.patch.object(fc, "attribute_bug", lambda *a, **k: None), \
             mock.patch.object(fc, "culprit_sequence", lambda c: list(selectors)), \
             mock.patch.object(fc.tri, "save_job", lambda st: self.saved_jobs.append(dict(st))), \
             mock.patch.object(fc, "save_state", lambda st: None):
            fc.advance_triage(self.s, dict(fc.DEFAULTS, **opts))
        return runs


    def disabled(self):
        return json.loads(self.cfg.read_text()).get("disable_syscalls", [])

    def test_triage_runs_with_reboot_on_hang(self):
        runs = self.advance({"stage": "MINIMIZE_CONN"})
        self.assertEqual(runs, [("run", "camp_t1", "--reboot-on-hang")])

    def test_no_repro_is_exhausted_and_benches_nothing(self):
        self.advance({"stage": "STUCK", "stuck_kind": "no-repro",
                      "conn_culprit": str(self.cfg)})
        self.assertEqual(self.s["exhausted_sigs"], ["SIG1"])
        self.assertEqual(self.s["exhausted_why"], {"SIG1": "no-repro"})
        self.assertEqual(self.disabled(), [])
        self.assertEqual(self.s["phase"], "fuzzing")

    def test_a_ring_only_reproducer_is_not_benched_either(self):
        self.advance({"stage": "STUCK", "stuck_kind": "ring-only",
                      "ring_copy": str(self.dir)})
        self.assertEqual(self.s["exhausted_why"], {"SIG1": "ring-only"})
        self.assertEqual(self.disabled(), [])

    def test_a_hang_in_crash_triage_benches_nothing_by_default(self):
        hung = self.dir / "hang_culprit.syz"
        hung.write_text("syz_IOConnectCallMethod$Foo_9(0x0)\n")
        self.advance({"stage": "STUCK", "stuck_kind": "hang", "hang_culprit": str(hung)},
                     selectors=["syz_IOConnectCallMethod$Foo_9"])
        self.assertEqual(self.disabled(), [])     # unverified: never benched
        self.assertEqual(self.s["exhausted_why"], {"SIG1": "hang"})

    def test_a_hang_benches_the_hung_program_under_its_own_key(self):
        hung = self.dir / "hang_culprit.syz"
        hung.write_text("syz_IOConnectCallMethod$Foo_9(0x0)\n")
        self.advance({"stage": "STUCK", "stuck_kind": "hang", "hang_culprit": str(hung)},
                     selectors=["syz_IOConnectCallMethod$Foo_9"], bench_hung_programs=True)
        self.assertEqual(self.disabled(), ["syz_IOConnectCallMethod$Foo_9"])
        with mock.patch.object(fc, "STATE_DIR", self.dir / "state"):
            cat = fc.load_qstate(str(self.cfg))["catalog"]
        self.assertIn("hang:camp_t1", cat)
        self.assertNotIn("SIG1", cat)             # not filed as the target crash
        self.assertEqual(self.s["exhausted_why"], {"SIG1": "hang"})

    def test_a_verified_connection_culprit_is_benched_when_calls_did_not_reduce(self):
        culprit = self.dir / "conn_culprit.syz"
        culprit.write_text("x\n")
        with mock.patch.object(fc, "STATE_DIR", self.dir / "state"):
            qs = fc.load_qstate(str(self.cfg))
            fc.qm.on_crash(qs, "SIG1", None)
            fc.save_qstate(str(self.cfg), qs)
        self.advance({"stage": "DONE", "final_culprit": str(culprit),
                      "conn_culprit": str(culprit), "calls_reduced": False})
        self.assertEqual(self.disabled(), ["syz_IOConnectCallMethod$Foo_5"])
        self.assertEqual(self.s.get("exhausted_sigs"), [])

    def test_a_hang_the_box_could_not_reboot_from_halts(self):
        self.advance({"stage": "MINIMIZE_CONN",
                      "needs_reboot": {"at": 1, "why": "sudo: a password is required"}})
        self.assertEqual(self.s["status"], "halted")
        self.assertIn("password is required", self.s["halt_reason"])

    # A CRASH_RING job (triage.py crash_ring): DONE benches only its last call.
    CULPRIT = ("r0 = syz_IOServiceOpen$Foo(0x0)\n"
               "syz_IOConnectCallMethod$Foo_1(r0)\n"
               "syz_IOConnectCallMethod$Foo_5(r0)\n"
               "syz_IOServiceClose(r0)\n")

    def crash_ring_done(self, **st):
        culprit = self.dir / "final_culprit.syz"
        culprit.write_text(self.CULPRIT)
        with mock.patch.object(fc, "STATE_DIR", self.dir / "state"):
            qs = fc.load_qstate(str(self.cfg))
            fc.qm.on_crash(qs, "SIG1", None)          # the sighting that started it
            fc.save_qstate(str(self.cfg), qs)
        self.advance(dict({"stage": "DONE", "crash_ring": True, "final_culprit": str(culprit),
                           "bench_call": "syz_IOConnectCallMethod$Foo_5"}, **st),
                     selectors=["syz_IOConnectCallMethod$Foo_1", "syz_IOConnectCallMethod$Foo_5"])
        with mock.patch.object(fc, "STATE_DIR", self.dir / "state"):
            return fc.load_qstate(str(self.cfg))["catalog"]["SIG1"]

    def test_a_crash_ring_culprit_benches_only_its_last_call_as_verified(self):
        rec = self.crash_ring_done()
        self.assertEqual(self.disabled(), ["syz_IOConnectCallMethod$Foo_5"])
        self.assertEqual((rec["category"], rec["disposition"]), (fc.qm.HARD, fc.qm.DISABLED))
        self.assertTrue(rec["leads"][-1]["verified"])
        self.assertEqual(rec["culprit_selectors"], ["syz_IOConnectCallMethod$Foo_5"])
        self.assertIn("SIG1", self.s["suppressed_sigs"])          # handled: not re-triaged
        self.assertEqual(self.s.get("exhausted_sigs"), [])
        self.assertEqual(self.s["phase"], "fuzzing")

    def test_a_crash_ring_culprit_without_a_bench_call_benches_its_last_call(self):
        self.crash_ring_done(bench_call=None)
        self.assertEqual(self.disabled(), ["syz_IOConnectCallMethod$Foo_5"])

    def test_a_crash_ring_unverified_culprit_is_exhausted_not_benched(self):
        lead = self.dir / "crash_lead.syz"
        lead.write_text(self.CULPRIT)
        self.advance({"stage": "STUCK", "stuck_kind": "unverified", "crash_ring": True,
                      "conn_culprit": str(lead)})
        self.assertEqual(self.disabled(), [])
        self.assertEqual(self.s["exhausted_sigs"], ["SIG1"])
        self.assertEqual(self.s["exhausted_why"], {"SIG1": "unverified"})

    def test_a_crash_ring_budget_is_exhausted_not_benched(self):
        self.advance({"stage": "STUCK", "stuck_kind": "crash-budget", "crash_ring": True})
        self.assertEqual(self.disabled(), [])
        self.assertEqual(self.s["exhausted_why"], {"SIG1": "crash-budget"})

    def test_a_crash_ring_job_has_room_for_its_reboot_budget(self):
        self.s["triage_boots"] = fc.DEFAULTS["triage_max_boots"] + 5
        self.advance({"stage": "CRASH_RING", "crash_ring": True, "hang_max_reboots": 30})
        self.assertNotEqual(self.s["status"], "halted")
        self.assertEqual(self.s["phase"], "triaging")
        # A merge-pipeline job keeps the plain advance cap (and past it is
        # stopped, not halted on: see test_a_crash_job_over_the_cap_...).
        self.s["triage_boots"] = fc.DEFAULTS["triage_max_boots"] + 5
        runs = self.advance({"stage": "MINIMIZE_CONN"})
        self.assertEqual(runs, [])
        self.assertEqual(self.s["phase"], "fuzzing")

    def test_a_crash_job_over_the_cap_is_stopped_and_exhausted(self):
        """Past triage_max_boots a crash job ends STUCK (campaign-budget), its
        signature is exhausted like a no-repro one, and fuzzing resumes."""
        self.s["status"] = "running"
        self.s["triage_boots"] = fc.DEFAULTS["triage_max_boots"]
        runs = self.advance({"stage": "MINIMIZE_CALLS", "name": "camp_t1"})
        self.assertEqual(runs, [])                       # no further advance run
        self.assertEqual(self.s["status"], "running")    # not halted
        self.assertEqual(self.s["phase"], "fuzzing")
        self.assertIsNone(self.s["triage_job"])
        self.assertEqual(self.s["triage_boots"], 0)
        self.assertEqual(self.s["exhausted_sigs"], ["SIG1"])
        self.assertEqual(self.s["exhausted_why"], {"SIG1": fc.CAMPAIGN_BUDGET})
        self.assertEqual(self.disabled(), [])
        self.assertEqual(len(self.saved_jobs), 1)
        job = self.saved_jobs[0]
        self.assertEqual((job["stage"], job["stuck_kind"], job["stuck_at"]),
                         ("STUCK", fc.CAMPAIGN_BUDGET, "MINIMIZE_CALLS"))

    def test_a_hang_job_over_the_cap_still_halts(self):
        self.s["triage_hang"] = True
        self.s["triage_boots"] = 10 ** 6
        self.advance({"stage": "MINIMIZE_CALLS"})
        self.assertEqual(self.s["status"], "halted")
        self.assertIn("triage stuck", self.s["halt_reason"])
        self.assertEqual(self.saved_jobs, [])


class SecondBugTest(unittest.TestCase):
    """A different bug panicking the box during minimization: filed once as a
    genuine find, seeded SUSPECT, and queued for its own triage."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": ["a"]})
        self.panics = self.dir / "panics"
        self.panics.mkdir()
        for n in ("t.panic", "o.panic"):
            (self.panics / n).write_text("x")
        self.prog = self.dir / "other_OTHER.syz"
        self.prog.write_text("syz_IOConnectCallMethod$Foo_7(0x0)\n")
        self.st = {"target_signature": "TARGET", "incidents": [
            {"report": "t.panic", "signature": "TARGET"},
            {"report": "o.panic", "signature": "OTHER", "title": "panic: x",
             "kext": "com.apple.Foo"}],
            "other_bugs": {"OTHER": {"program": str(self.prog)}}}
        self.s = fc.init_state("camp")
        self.s.update({"phase": "triaging", "triage_job": "camp_t1",
                       "triage_bug_sig": "TARGET", "current_config": str(self.cfg)})
        self.d = dict(fc.DEFAULTS, items=[{"config": str(self.cfg), "max_hours": 2}])
        self.routed = []
        for p in (mock.patch.object(fc, "STATE_DIR", self.dir / "state"),
                  mock.patch.object(fc, "PANIC_DIRS", [self.panics]),
                  mock.patch.object(fc, "route_bug_registry",
                                    lambda p, *a, **kw: self.routed.append(
                                        (Path(p).name, kw.get("origin"))))):
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self._tmp.cleanup()

    def test_each_panic_is_routed_once_with_its_origin(self):
        fc.route_triage_panics(self.s, self.st, "camp_t1")
        fc.route_triage_panics(self.s, self.st, "camp_t1")     # the next advance
        self.assertEqual(self.routed, [("t.panic", "triage"),
                                       ("o.panic", "fuzz-during-triage")])

    def test_a_second_bug_is_seeded_suspect(self):
        fc.route_triage_panics(self.s, self.st, "camp_t1")
        rec = fc.load_qstate(str(self.cfg))["catalog"]["OTHER"]
        self.assertEqual((rec["disposition"], rec["occurrence_count"]), (fc.qm.SUSPECTED, 1))
        self.assertNotIn("TARGET", fc.load_qstate(str(self.cfg))["catalog"])

    def test_a_second_bug_is_queued_once(self):
        fc.queue_second_bugs(self.s, self.st, "camp_t1")
        fc.queue_second_bugs(self.s, self.st, "camp_t1")
        self.assertEqual([q["sig"] for q in self.s["triage_queue"]], ["OTHER"])
        self.assertEqual(self.s["triage_queue"][0]["program"], str(self.prog))

    def test_an_exhausted_or_benched_second_bug_is_not_queued(self):
        self.s["exhausted_sigs"] = ["OTHER"]
        fc.queue_second_bugs(self.s, self.st, "camp_t1")
        self.assertEqual(self.s["triage_queue"], [])
        self.s["exhausted_sigs"] = []
        qs = fc.load_qstate(str(self.cfg))
        fc.qm.bench_lead(qs, "OTHER", ["A"], "x")
        fc.save_qstate(str(self.cfg), qs)
        fc.queue_second_bugs(self.s, self.st, "camp_t2")
        self.assertEqual(self.s["triage_queue"], [])

    def finish_job(self, spent=0.0):
        """End the current job (DONE, nothing to bench) and return the ring a
        queued triage was started from, if any."""
        started = []
        self.s["triage_seconds"] = spent
        with mock.patch.object(fc, "triage", lambda *a, **k: (0, "")), \
             mock.patch.object(fc, "triage_state", lambda job: dict(self.st, stage="DONE")), \
             mock.patch.object(fc, "attribute_bug", lambda *a, **k: None), \
             mock.patch.object(fc, "quarantine_apply_culprit", lambda *a, **k: None), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "begin_triage",
                               lambda s, d, sig, ring=None: started.append((sig, ring)) or True):
            fc.advance_triage(self.s, self.d)
        return started

    def test_the_queued_bug_is_triaged_when_the_job_ends(self):
        before = self.s["panic_sig_watermark"]
        os.utime(self.panics / "o.panic", (before + 100, before + 100))
        started = self.finish_job()
        self.assertEqual(len(started), 1)
        sig, ring = started[0]
        self.assertEqual(sig, "OTHER")
        self.assertEqual((ring / "slot_0000.syz").read_text(),
                         "id=0\n" + self.prog.read_text())
        self.assertEqual(self.s["triage_queue"], [])
        self.assertNotIn("camp_t1", self.s["triage_seen"])
        # the next fuzzing crash must not fingerprint the triage panics again
        self.assertGreaterEqual(self.s["panic_sig_watermark"], before + 100)

    def test_a_spent_budget_drops_the_queue(self):
        self.d["clock"] = "wall"      # the clock that charges triage_seconds
        self.assertEqual(self.finish_job(spent=7200.0), [])
        self.assertEqual(self.s["triage_queue"], [])

    def test_advancing_the_config_drops_the_queue(self):
        self.s["triage_queue"] = [{"sig": "OTHER", "program": "p"}]
        fc.advance_config(self.s)
        self.assertEqual(self.s["triage_queue"], [])


class DisplayFixesTest(unittest.TestCase):
    """Bugs seen in real campaign logs: a lost crash window, "HALT: None", a
    phantom hang after a halt, and a hardcoded launchd domain."""

    def test_the_session_is_named_before_it_starts(self):
        s = fc.init_state("camp")
        s.update({"session_id": None, "current_config": None})
        saved_at_start = []

        def session(verb, *a, **k):
            saved_at_start.append((verb, dict(saved[-1])))
            return 0, ""
        saved = []
        with mock.patch.object(fc, "inspect", lambda sid: {"found": False}), \
             mock.patch.object(fc, "apply_disabled", lambda *a: None), \
             mock.patch.object(fc, "load_qstate", lambda c: {}), \
             mock.patch.object(fc, "results_commit", lambda *a, **k: None), \
             mock.patch.object(fc, "session", session), \
             mock.patch.object(fc, "save_state", lambda st: saved.append(dict(st))):
            fc.ensure_running(s, "/cfg/x.cfg", dict(fc.DEFAULTS))
        verb, state = saved_at_start[0]
        self.assertEqual(verb, "start")
        self.assertEqual(state["session_id"], fc.config_id("/cfg/x.cfg"))
        self.assertEqual(state["current_config"], "/cfg/x.cfg")

    def reconcile(self, info, s=None):
        s = s or fc.init_state("camp")
        s["session_id"] = s.get("session_id") or "sess"
        s["current_config"] = s.get("current_config") or "/cfg/x.cfg"
        calls = []
        with mock.patch.object(fc, "inspect", lambda sid: info), \
             mock.patch.object(fc, "session", lambda *a, **k: calls.append(a) or (0, "")), \
             mock.patch.object(fc, "collect_and_prune", lambda *a: calls.append("incident")), \
             mock.patch.object(fc, "save_state", lambda st: None):
            end = fc.reconcile_boot(s, dict(fc.DEFAULTS))
        return s, calls, end

    def test_a_deliberately_stopped_run_is_not_a_hang(self):
        s, calls, _ = self.reconcile({
            "found": True, "status": "stopped", "pid_alive": False,
            "uncollected": {"run_started": "x"}, "panic_evidence": False})
        self.assertEqual(s["hangs"], 0)
        self.assertEqual(s["incidents"], [])
        self.assertEqual(calls, [("collect", "sess", "snapshot")])

    def test_a_run_that_died_uncollected_is_still_an_incident(self):
        s, calls, _ = self.reconcile({
            "found": True, "status": "crashed", "pid_alive": False,
            "uncollected": {"run_started": "x"}, "panic_evidence": False,
            "panics": [], "run_started_epoch": None})
        self.assertEqual(s["hangs"], 1)
        self.assertIn("incident", calls)

    def test_a_previous_runs_record_does_not_end_the_new_run_early(self):
        """Named before its manager started, then the box went down: the record
        found is the previous, collected run, which ended before this one opened."""
        s = fc.init_state("camp")
        s.update({"session_id": "sess", "run_prep_started": 5000.0})
        _, _, end = self.reconcile({
            "found": True, "status": "stopped", "pid_alive": False, "uncollected": None,
            "run_started_epoch": 1000.0, "last_activity_epoch": 2000.0,
            "boot_epoch": 6000.0}, s)
        self.assertEqual(end, 5000.0)
        self.assertEqual(s["active_seconds"], 0.0)

    def test_a_user_halt_has_a_reason(self):
        s = fc.init_state("camp")
        with mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "session", lambda *a, **k: (0, "")):
            fc.cmd_halt("camp")
        self.assertEqual((s["status"], s["halt_reason"]), ("halted", "halted by user"))
        with mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None):
            fc.cmd_resume("camp")
        self.assertIsNone(s["halt_reason"])

    def test_agent_domains_follow_the_install_not_a_fixed_uid(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "fuzz"
            agents = home / "Library" / "LaunchAgents"
            agents.mkdir(parents=True)
            (agents / ("%s.plist" % fc.plist_label("camp"))).write_text("x")
            users = [types.SimpleNamespace(pw_uid=503, pw_dir=str(home)),
                     types.SimpleNamespace(pw_uid=501, pw_dir=str(Path(tmp) / "wan"))]
            with mock.patch.object(fc.pwd, "getpwall", lambda: users), \
                 mock.patch.object(fc, "state_path", lambda n: Path(tmp) / "absent.json"):
                self.assertEqual(fc.agent_domains("camp"), ["gui/503"])


class AttributionTest(unittest.TestCase):
    """What each incident says about the crash: signature, kexts, bug, decision."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.cfg = write_cfg(self.dir, {
            "target": "darwin/arm64",
            "workdir": "/Users/Shared/fuzz-run/workdir/AppleSMC/261016_cov",
            "kext_coverage": {"kext_id": 2},
            "enable_syscalls": ["syz_IOServiceOpen$AppleSMCKeysEndpoint_AppleSMCClient",
                                "syz_IOConnectCallMethod$AppleSMCClient_0"]})

    def tearDown(self):
        self._tmp.cleanup()

    def test_fuzzed_target_reads_the_config(self):
        t = fc.fuzzed_target(str(self.cfg))
        self.assertEqual(t, {"kext_id": 2, "kext": "AppleSMC",
                             "services": ["AppleSMCKeysEndpoint"]})

    def test_kext_match(self):
        t = fc.fuzzed_target(str(self.cfg))
        self.assertIs(fc.kext_matches(t, "AppleSMC"), True)
        self.assertIs(fc.kext_matches(t, "IOSurface"), False)
        self.assertIsNone(fc.kext_matches(t, "kernel"))
        self.assertIsNone(fc.kext_matches(t, None))

    def crash(self, decision="resume", sig="SIG9", kext="IOSurface", begin=False):
        s = fc.init_state("camp")
        s.update({"session_id": "sess", "current_config": str(self.cfg)})
        fc.record_incident(s, dict(fc.DEFAULTS), "crash",
                           {"run_started_epoch": 1.0, "panic_evidence": True}, 2.0)

        def latest(st):
            st["last_panic"] = {"signature": sig, "title": "panic: x", "crashing_kext": kext}
            return sig
        with mock.patch.object(fc, "STATE_DIR", self.dir / "state"), \
             mock.patch.object(fc, "route_bug_registry", lambda *a, **k: ["BUG-0007"]), \
             mock.patch.object(fc, "latest_panic_signature", latest), \
             mock.patch.object(fc, "quarantine_decide", lambda st, g: decision), \
             mock.patch.object(fc, "begin_triage",
                               lambda st, d, g: st.update(triage_job="camp_t3") or begin):
            fc.handle_crash(s, dict(fc.DEFAULTS), {"panics": ["/p.panic"]})
        return s["incidents"][-1]

    def test_a_crash_outside_the_fuzzed_kext_is_flagged(self):
        inc = self.crash()
        self.assertEqual((inc["fuzzed_kext"], inc["kext_id"]), ("AppleSMC", 2))
        self.assertEqual((inc["signature"], inc["crashing_kext"]), ("SIG9", "IOSurface"))
        self.assertIs(inc["kext_match"], False)
        self.assertEqual(inc["bug_ids"], ["BUG-0007"])
        self.assertIn("NOT the fuzzed AppleSMC", fc.incident_line(inc))

    def test_the_decision_and_triage_job_are_recorded(self):
        inc = self.crash(decision="triage", kext="AppleSMC", begin=True)
        self.assertEqual((inc["decision"], inc["triage_job"]), ("triage", "camp_t3"))
        self.assertIs(inc["kext_match"], True)
        line = fc.incident_line(inc)
        self.assertIn("sig SIG9 BUG-0007", line)
        self.assertIn("-> triage camp_t3", line)

    def test_route_bug_registry_returns_the_bug_ids(self):
        out = "NEW BUG  BUG-0012 [new]  Drv:m:READ\n"
        with mock.patch.object(fc, "BUG_REGISTRY", self.cfg), \
             mock.patch.object(fc, "BUGS_DIR", self.dir / "bugs"), \
             mock.patch.object(fc.subprocess, "run",
                               lambda *a, **k: types.SimpleNamespace(returncode=0, stdout=out)):
            self.assertEqual(fc.route_bug_registry("/p.panic"), ["BUG-0012"])


class ExhaustedRecurrenceTest(unittest.TestCase):
    """An exhausted signature that keeps panicking the box: counted, then a lead
    is benched so it stops costing a reboot every time."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": ["a"]})
        self.ring = ring = self.dir / "wd" / "ring_buffer"
        ring.mkdir(parents=True)
        (ring / "slot_0001.syz").write_text(
            "id=9\nsyz_IOConnectCallMethod$Foo_1(r0)\nsyz_IOConnectCallMethod$Foo_2(r0)\n")
        (ring / "slot_0002.syz").write_text("id=3\nolder()\n")
        # The program executing at the panic: not the newest slot, which was
        # queued behind it.
        (ring / "slot_0003.syz").write_text(
            "id=7\nr0 = syz_IOServiceOpen$Foo(0x0)\nsyz_IOConnectCallMethod$Foo_5(r0)\n"
            "syz_IOConnectTrap0$Foo_6(r0, 0x6)\nsyz_IOServiceClose(r0)\n")
        (ring / "executing").write_text("id=7\n")
        self.s = fc.init_state("camp")
        self.s.update({"current_config": str(self.cfg), "exhausted_sigs": ["SIG1"],
                       "exhausted_why": {"SIG1": "no-repro"}})

    def tearDown(self):
        self._tmp.cleanup()

    def test_newest_ring_program_is_the_highest_id_without_its_header(self):
        out = fc.newest_ring_program(self.dir / "wd", self.dir / "lead.syz")
        self.assertEqual(Path(out).read_text(),
                         "syz_IOConnectCallMethod$Foo_1(r0)\nsyz_IOConnectCallMethod$Foo_2(r0)\n")
        self.assertIsNone(fc.newest_ring_program(self.dir / "nowhere", self.dir / "x.syz"))

    def recur(self, times=4):
        info = {"panics": [], "workdir": str(self.dir / "wd")}
        with mock.patch.object(fc, "STATE_DIR", self.dir / "state"), \
             mock.patch.object(fc, "route_bug_registry", lambda *a, **k: None), \
             mock.patch.object(fc, "latest_panic_signature", lambda s: "SIG1"), \
             mock.patch.object(fc, "culprit_sequence",
                               lambda c: self.fail("every selector of %s was read" % c)):
            results = [fc.handle_crash(self.s, dict(fc.DEFAULTS), info) for _ in range(times)]
            disabled = json.loads(self.cfg.read_text()).get("disable_syscalls", [])
            rec = fc.load_qstate(str(self.cfg))["catalog"]["SIG1"]
        return results, disabled, rec

    def test_lead_is_benched_after_the_tolerate_budget(self):
        # Only the LAST method/trap call of the program executing at the panic,
        # not every selector of it, nor of the newest slot.
        results, disabled, rec = self.recur()
        self.assertEqual(results, [False] * 4)      # never re-triaged
        self.assertEqual(disabled, ["syz_IOConnectTrap0$Foo_6"])
        self.assertEqual(len(rec["leads"]), 1)      # benched once, on the 4th
        self.assertFalse(rec["leads"][0]["verified"])
        self.assertEqual(rec["leads"][0]["selectors"], ["syz_IOConnectTrap0$Foo_6"])

    def test_without_the_executing_marker_the_newest_program_is_the_lead(self):
        (self.ring / "executing").unlink()
        _, disabled, _ = self.recur()
        self.assertEqual(disabled, ["syz_IOConnectCallMethod$Foo_2"])


class BacktraceBenchTest(unittest.TestCase):
    """A crash triage that ends without a culprit still benches the
    setProperties calls of the newest ring program when the panic backtrace
    goes through a setProperties MIG stub (setprops_kernel_ranges)."""

    UUID = "0e8e3a5b-0ede-3af5-b12a-8f2004907818"
    CONN = "syz_IOConnectSetCFProperties$IONetworkUserClient_props"
    CONN2 = "syz_IOConnectSetCFProperties$IOUserEthernetResourceUserClient_props"
    REG = "syz_IORegistryEntrySetCFProperties$IONetworkInterface_props"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": ["a"]})
        self.ring = self.dir / "ring_buffer"
        self.ring.mkdir()
        (self.ring / "slot_0000.syz").write_text("id=4\n%s(r0, 0x0)\n" % self.CONN2)
        self.newest(self.CONN, self.REG)
        self.s = fc.init_state("camp")
        self.s["current_config"] = str(self.cfg)
        self.s["triage_panic"] = {"kernel_uuid": self.UUID,
                                  "frames": ["kernel+0x619e8", "IONetworkingFamily+0x13b50",
                                             "kernel+0x877d08", "kernel+0x193968", "?"]}

    def tearDown(self):
        self._tmp.cleanup()

    def newest(self, *calls):
        lines = ["r0 = syz_IOServiceOpen$IONetworkInterface_IONetworkUserClient(0x0)",
                 "syz_IOConnectCallMethod$IONetworkUserClient_1(r0)"]
        lines += ["%s(r0, &(0x7f0000000000)='<dict/>')" % c for c in calls]
        (self.ring / "slot_0001.syz").write_text("id=9\n" + "\n".join(lines) + "\n")

    def bench(self, d=None):
        st = {"ring_buffer": str(self.ring)}
        with mock.patch.object(fc, "STATE_DIR", self.dir / "state"), \
             mock.patch.object(fc, "evidence_root", lambda s: self.dir / "ev"):
            done = fc.backtrace_bench(self.s, d or dict(fc.DEFAULTS), st, "SIG1", str(self.cfg))
            disabled = json.loads(self.cfg.read_text()).get("disable_syscalls", [])
            rec = fc.load_qstate(str(self.cfg))["catalog"].get("SIG1")
        return done, disabled, rec

    def test_stub_ranges_match_the_25F84_bef4_frames(self):
        self.assertEqual(fc.setprops_stub_calls(self.s["triage_panic"],
                                                fc.DEFAULTS["setprops_kernel_ranges"]),
                         ["syz_IOConnectSetCFProperties"])

    def test_connect_stub_benches_only_connect_calls_of_the_newest_slot(self):
        done, disabled, rec = self.bench()
        self.assertTrue(done)
        self.assertEqual(disabled, [self.CONN])           # not REG, not the older slot's CONN2
        self.assertEqual(rec["category"], "HARD")
        self.assertFalse(rec["leads"][0]["verified"])

    def test_every_matching_call_is_benched_hard(self):
        self.newest(self.CONN, self.CONN2, self.CONN)
        done, disabled, rec = self.bench()
        self.assertTrue(done)
        self.assertEqual(sorted(disabled), sorted([self.CONN, self.CONN2]))
        self.assertEqual([l["selectors"] for l in rec["leads"]], [[self.CONN], [self.CONN2]])
        self.assertEqual(rec["disposition"], "disabled")   # HARD each, not a rotating group

    def test_no_bench_without_a_stub_frame(self):
        self.s["triage_panic"]["frames"] = ["kernel+0x619e8", "IONetworkingFamily+0x13b50"]
        self.assertEqual(self.bench()[:2], (False, []))

    def test_no_bench_on_an_unknown_kernel(self):
        self.s["triage_panic"]["kernel_uuid"] = "00000000-0000-0000-0000-000000000000"
        self.assertEqual(self.bench()[:2], (False, []))

    def test_no_bench_when_the_newest_slot_has_no_matching_call(self):
        self.newest(self.REG)
        self.assertEqual(self.bench()[:2], (False, []))

    def test_no_bench_without_the_triage_panic(self):
        self.s["triage_panic"] = None
        self.assertEqual(self.bench()[:2], (False, []))


class ClockTest(unittest.TestCase):
    """The three budget clocks and their lifetime totals.

    A finished 2h campaign reported active_seconds 0.0 because the per-config
    budget reset was also the only record of how long the campaign ran."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_wall_is_the_sum_of_the_three(self):
        s = {"active_seconds": 100.0, "triage_seconds": 20.0, "overhead_seconds": 5.0}
        self.assertEqual(fc.wall_seconds(s), 125.0)

    def test_budget_clock_fuzz_ignores_triage_and_reboots(self):
        s = {"active_seconds": 100.0, "triage_seconds": 900.0, "overhead_seconds": 900.0}
        self.assertEqual(fc.budget_spent(s, {"clock": "fuzz"}), 100.0)

    def test_budget_clock_wall_charges_everything(self):
        s = {"active_seconds": 100.0, "triage_seconds": 900.0, "overhead_seconds": 900.0}
        self.assertEqual(fc.budget_spent(s, {"clock": "wall"}), 1900.0)

    def test_default_budget_clock_is_real(self):
        """An item asked for 6h ends 6h after it started, whatever happened in
        between: the operator can say when the box frees up. One default for
        plans and for a legacy definition that says nothing."""
        self.assertEqual(fc.budget_clock({}), "real")
        self.assertEqual(fc.planlib.DEFAULT_CLOCK, "real")

    def test_wall_is_never_less_than_fuzz(self):
        """So the default can only ever end a campaign sooner, never overrun."""
        s = {"active_seconds": 100.0, "triage_seconds": 50.0,
             "overhead_seconds": 25.0}
        self.assertGreaterEqual(fc.budget_spent(s, {"clock": "wall"}),
                                fc.budget_spent(s, {"clock": "fuzz"}))

    def test_budget_spent_while_triaging_finishes_the_job_then_advances(self):
        """A job is not abandoned half-way when the budget runs out (that used to
        end the whole campaign, so later configs never ran): it is finished, and
        the config is advanced without starting a manager only to stop it."""
        s = fc.init_state("camp")
        s.update({"phase": "triaging", "triage_job": "camp_t1",
                  "triage_bug_sig": "S", "active_seconds": 3600.0,
                  "triage_seconds": 3600.0})
        d = dict(fc.DEFAULTS, clock="wall", loop=False,
                 items=[{"config": "/x.cfg", "max_hours": 2}], name="camp")
        advanced, commits = [], []

        def finish(st, dd):
            advanced.append(1)
            st["phase"] = "fuzzing"
            st["triage_job"] = None

        def no_start(*a, **k):
            raise AssertionError("a manager was started on a spent budget")

        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "load_def", lambda n: d), \
             mock.patch.object(fc, "advance_triage", finish), \
             mock.patch.object(fc, "ensure_running", no_start), \
             mock.patch.object(fc, "results_commit",
                               lambda st, dd, ev, cfg=None, **k: commits.append(ev)), \
             mock.patch.object(fc, "reconcile_boot", lambda *a: None), \
             mock.patch.object(fc, "reconcile_gap", lambda *a, **k: None), \
             mock.patch.object(fc, "reconcile_triage_gap", lambda *a, **k: None), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "breaker", lambda *a: None):
            fc.cmd_run("camp")
        self.assertEqual(advanced, [1])         # the job was finished
        self.assertEqual(commits, ["end"])      # the config was closed
        self.assertEqual(s["cursor"], 1)
        self.assertEqual(s["status"], "done")   # one item, nothing after it

    def test_triage_phase_continues_while_budget_remains(self):
        s = fc.init_state("camp")
        s.update({"phase": "triaging", "triage_job": "camp_t1",
                  "triage_bug_sig": "S", "active_seconds": 60.0})
        d = dict(fc.DEFAULTS, clock="wall",
                 items=[{"config": "/x.cfg", "max_hours": 2}], name="camp")
        advanced = []

        def stop_after_one(st, dd):
            advanced.append(1)
            st["status"] = "halted"

        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "load_def", lambda n: d), \
             mock.patch.object(fc, "advance_triage", stop_after_one), \
             mock.patch.object(fc, "reconcile_boot", lambda *a: None), \
             mock.patch.object(fc, "reconcile_gap", lambda *a, **k: None), \
             mock.patch.object(fc, "reconcile_triage_gap", lambda *a, **k: None), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "breaker", lambda *a: None):
            fc.cmd_run("camp")
        self.assertEqual(advanced, [1])

    def test_roll_banks_totals_and_zeroes_the_budget(self):
        s = fc.init_state("camp")
        s.update({"active_seconds": 60.0, "triage_seconds": 30.0, "overhead_seconds": 10.0})
        fc.roll_budget_clocks(s)
        self.assertEqual(s["active_seconds"], 0.0)
        self.assertEqual(s["total_active_seconds"], 60.0)
        self.assertEqual(fc.lifetime(s, "active_seconds"), 60.0)
        self.assertEqual(fc.lifetime_wall(s), 100.0)

    def test_lifetime_survives_repeated_advances(self):
        """The bug this exists to prevent: time vanishing on config advance."""
        s = fc.init_state("camp")
        for _ in range(3):
            s["active_seconds"] = 60.0
            fc.roll_budget_clocks(s)
        self.assertEqual(fc.lifetime(s, "active_seconds"), 180.0)

    def test_roll_rebases_run_active_base(self):
        """A stale base would re-add the previous config's time on the next run."""
        s = fc.init_state("camp")
        s.update({"active_seconds": 60.0, "run_active_base": 60.0})
        fc.roll_budget_clocks(s)
        self.assertEqual(s["run_active_base"], 0.0)

    def test_a_halt_is_not_charged_as_rebooting(self):
        # The run ended at 16:35:50, the campaign sat halted, `resume` ran at
        # 16:41:40 and the driver at 16:41:53: only the 13s after the resume
        # are relaunch overhead. Counting from the run's end charged 6 minutes.
        end = time.time() - 363
        s = fc.init_state("camp")
        s["resumed_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 13))
        with mock.patch.object(fc, "boot_epoch", lambda: end - 3600):
            fc.reconcile_gap(s, dict(fc.DEFAULTS), since=fc.gap_origin(s, end))
        self.assertLess(s["overhead_seconds"], 20)
        # no resume: the origin is what the caller had
        self.assertEqual(fc.gap_origin(fc.init_state("camp"), end), end)
        # a resume before the last run ended changes nothing
        old = fc.init_state("camp")
        old["resumed_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(end - 60))
        self.assertEqual(fc.gap_origin(old, end), end)

    def test_resume_stamps_the_end_of_the_halt(self):
        s = fc.init_state("camp")
        s["status"] = "halted"
        with mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None):
            fc._set_status("camp", "running")
        self.assertLess(abs(fc.timefmt.to_epoch(s["resumed_at"]) - time.time()), 5)

    def test_reconcile_gap_charges_reboot_overhead(self):
        s = fc.init_state("camp")
        s["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                        time.gmtime(time.time() - 120))
        fc.reconcile_gap(s, dict(fc.DEFAULTS))
        self.assertGreaterEqual(s["overhead_seconds"], 110)
        self.assertLessEqual(s["overhead_seconds"], 130)

    def test_reconcile_gap_caps_an_idle_rig(self):
        """A week of downtime is not reboot overhead; capping keeps wall honest."""
        s = fc.init_state("camp")
        s["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                        time.gmtime(time.time() - 7 * 86400))
        with mock.patch.object(fc, "boot_epoch", lambda: None):
            fc.reconcile_gap(s, dict(fc.DEFAULTS))
        self.assertEqual(s["overhead_seconds"], fc.DEFAULTS["max_boot_gap_seconds"])

    def test_reconcile_gap_never_charges_more_than_one_cap(self):
        """Powered off for days after a panic: still one cap, not one per part."""
        now = 1_000_000.0
        s = fc.init_state("camp")
        with mock.patch.object(fc, "boot_epoch", lambda: now - 60):
            fc.reconcile_gap(s, dict(fc.DEFAULTS), since=now - 3 * 86400, now=now)
        self.assertEqual(s["overhead_seconds"], fc.DEFAULTS["max_boot_gap_seconds"])

    def test_a_late_manual_relaunch_is_not_overhead(self):
        """Rebooted Saturday, driver started by hand Monday: the reboot counts,
        the weekend after it does not."""
        now = 1_000_000.0
        s = fc.init_state("camp")
        with mock.patch.object(fc, "boot_epoch", lambda: now - 2 * 86400):
            fc.reconcile_gap(s, dict(fc.DEFAULTS), since=now - 2 * 86400 - 90, now=now)
        self.assertEqual(s["overhead_seconds"], 90 + fc.DEFAULTS["max_relaunch_seconds"])

    def test_crash_found_after_a_long_power_off_is_not_fuzzing(self):
        """The 68h41m bug: a run discovered dead on the next boot was charged as
        fuzzing up to the moment it was found, through the whole downtime."""
        now = 1_000_000.0
        s = fc.init_state("camp")
        s.update({"session_id": "sid", "current_config": "/x.cfg",
                  "run_prep_started": now - 68 * 3600 - 700})
        info = {"found": True, "status": "crashed", "pid_alive": False,
                "uncollected": {"run_started": "x"}, "panic_evidence": False,
                "run_started_epoch": now - 68 * 3600 - 690,
                "fuzz_started_epoch": now - 68 * 3600 - 660,
                "last_activity_epoch": now - 68 * 3600,      # last log line
                "boot_epoch": now - 120}
        with mock.patch.object(fc, "inspect", lambda sid: info), \
             mock.patch.object(fc, "collect_and_prune", lambda *a: None), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "boot_epoch", lambda: now - 120), \
             mock.patch.object(fc.time, "time", lambda: now):
            end = fc.reconcile_boot(s, dict(fc.DEFAULTS))
            fc.reconcile_gap(s, dict(fc.DEFAULTS), since=end)
        self.assertAlmostEqual(s["active_seconds"], 660, delta=1)
        self.assertAlmostEqual(s["prep_seconds"], 40, delta=1)
        # the panic->boot part alone exceeds the cap; nothing beyond one cap
        self.assertEqual(s["overhead_seconds"], fc.DEFAULTS["max_boot_gap_seconds"])
        self.assertEqual(s["incidents"][-1]["ran_seconds"], 690)

    def test_a_run_that_never_executed_is_all_preparation(self):
        now = 5000.0
        s = fc.init_state("camp")
        s.update({"run_prep_started": now - 100})
        fc.close_run(s, {"run_started_epoch": now - 90, "fuzz_started_epoch": None},
                     now - 88)
        self.assertEqual(s["active_seconds"], 0.0)
        self.assertAlmostEqual(s["prep_seconds"], 12, delta=0.01)
        self.assertIsNone(s["run_prep_started"])

    def test_closing_a_run_twice_counts_it_once(self):
        now = 5000.0
        s = fc.init_state("camp")
        s.update({"run_prep_started": now - 100})
        info = {"run_started_epoch": now - 95, "fuzz_started_epoch": now - 80}
        fc.close_run(s, info, now)
        fc.close_run(s, info, now)
        self.assertAlmostEqual(s["active_seconds"], 80, delta=0.01)
        self.assertAlmostEqual(s["prep_seconds"], 20, delta=0.01)

    def test_reattaching_does_not_recount_the_open_run(self):
        """Re-basing on attach re-added the run's elapsed time on every relaunch."""
        s = fc.init_state("camp")
        s.update({"session_id": "x", "active_seconds": 300.0, "run_active_base": 100.0,
                  "prep_seconds": 30.0, "run_prep_base": 0.0, "run_prep_started": 1000.0})
        alive = {"found": True, "status": "running", "pid_alive": True,
                 "run_started_epoch": 1010.0}
        with mock.patch.object(fc, "inspect", lambda sid: alive), \
             mock.patch.object(fc, "apply_disabled", lambda *a: None), \
             mock.patch.object(fc, "load_qstate", lambda c: {}), \
             mock.patch.object(fc, "save_state", lambda st: None):
            fc.ensure_running(s, "/cfg/x.cfg", dict(fc.DEFAULTS))
        self.assertEqual(s["run_active_base"], 100.0)
        self.assertEqual(s["run_prep_started"], 1000.0)

    def test_reattaching_a_closed_run_counts_only_what_came_after(self):
        """The review's case: a halt closes the run but leaves its manager alive.
        Re-attaching reopened it from the manager's own start, on bases that
        already held it -- an hour of fuzzing read as two."""
        t0 = 1_000_000.0
        s = fc.init_state("camp")
        s.update({"session_id": "x", "run_prep_started": t0})
        run = {"run_started_epoch": t0 + 5, "fuzz_started_epoch": t0 + 60}
        fc.close_run(s, run, t0 + 3600)                     # halted after 1h
        self.assertAlmostEqual(s["active_seconds"], 3540, delta=0.01)
        alive = dict(run, found=True, status="running", pid_alive=True)
        with mock.patch.object(fc, "inspect", lambda sid: alive), \
             mock.patch.object(fc, "apply_disabled", lambda *a: None), \
             mock.patch.object(fc, "load_qstate", lambda c: {}), \
             mock.patch.object(fc, "save_state", lambda st: None):
            fc.ensure_running(s, "/cfg/x.cfg", dict(fc.DEFAULTS))
        fc.account_run(s, alive, t0 + 3660)                # one poll, 60s later
        self.assertAlmostEqual(s["active_seconds"], 3600, delta=0.01)
        self.assertAlmostEqual(s["prep_seconds"], 60, delta=0.01)

    def test_a_breaker_halt_stops_the_manager(self):
        s = fc.init_state("camp")
        s.update({"session_id": "sid", "current_config": "/x.cfg"})
        d = dict(fc.DEFAULTS, poll_seconds=0, stop_check_seconds=0.01, name="camp")
        calls = []
        alive = {"found": True, "pid_alive": True, "exec_total": 1,
                 "run_started_epoch": time.time()}
        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "inspect", lambda sid: alive), \
             mock.patch.object(fc, "breaker", lambda *a: "low disk"), \
             mock.patch.object(fc, "quarantine_rotate_due", lambda st: False), \
             mock.patch.object(fc, "stuck_executor_seconds", lambda dd, sid=None: None), \
             mock.patch.object(fc, "results_commit", lambda *a, **k: None), \
             mock.patch.object(fc, "session", lambda *a, **k: calls.append(a) or (0, "")):
            self.assertEqual(fc.supervise(s, d, "sid", budget=10 ** 9), "halted")
        self.assertIn(("stop", "sid"), calls)

    def test_wall_includes_preparation(self):
        s = {"prep_seconds": 7.0, "active_seconds": 100.0, "triage_seconds": 20.0,
             "overhead_seconds": 5.0}
        self.assertEqual(fc.wall_seconds(s), 132.0)
        self.assertEqual(fc.budget_spent(s, {"clock": "fuzz"}), 100.0)

    def test_triage_advance_cut_by_a_panic_is_split_at_the_last_probe(self):
        """Up to the crashing probe is minimization; after it, rebooting."""
        now = 1_000_000.0
        job = self.dir / "job"
        job.mkdir()
        ck = job / "conn_state.json"
        ck.write_text(json.dumps({"attempting_at": now - 400}))
        os.utime(ck, (now - 400, now - 400))
        s = fc.init_state("camp")
        s.update({"phase": "triaging", "triage_job": "camp_t1",
                  "triage_advance_started": now - 1000})
        with mock.patch.object(fc, "boot_epoch", lambda: now - 100), \
             mock.patch.object(fc, "triage_state", lambda j: {"dir": str(job)}):
            fc.reconcile_triage_gap(s, dict(fc.DEFAULTS), last_save=now - 1000, now=now)
        self.assertAlmostEqual(s["triage_seconds"], 600, delta=0.01)
        self.assertAlmostEqual(s["overhead_seconds"], 400, delta=0.01)
        self.assertIsNone(s["triage_advance_started"])

    def test_a_ring_replay_cut_by_a_panic_is_split_at_its_last_slot(self):
        now = 1_000_000.0
        job = self.dir / "job"
        job.mkdir()
        ck = job / "replay_state.json"
        ck.write_text(json.dumps({"pending": "replay", "pending_at": now - 700}))
        os.utime(ck, (now - 300, now - 300))     # rewritten before the last slot
        s = fc.init_state("camp")
        s.update({"phase": "triaging", "triage_job": "camp_t1",
                  "triage_advance_started": now - 1000})
        with mock.patch.object(fc, "boot_epoch", lambda: now - 100), \
             mock.patch.object(fc, "triage_state", lambda j: {"dir": str(job)}):
            fc.reconcile_triage_gap(s, dict(fc.DEFAULTS), last_save=now - 1000, now=now)
        self.assertAlmostEqual(s["triage_seconds"], 700, delta=0.01)

    def test_reconcile_gap_tolerates_a_missing_timestamp(self):
        s = fc.init_state("camp")
        s["updated_at"] = None
        fc.reconcile_gap(s, dict(fc.DEFAULTS))
        self.assertEqual(s["overhead_seconds"], 0.0)

    def test_triage_time_lands_on_the_triage_clock(self):
        """An advance charges minimization, never the fuzzing budget."""
        s = fc.init_state("camp")
        s.update({"phase": "triaging", "triage_job": "camp_t1", "triage_bug_sig": "S"})
        d = dict(fc.DEFAULTS)
        d["triage_retry_seconds"] = 0
        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "triage", lambda *a, **k: (0, "")), \
             mock.patch.object(fc, "triage_state", lambda job: {"stage": "MINIMIZE_CONN"}), \
             mock.patch.object(fc, "route_triage_panics", lambda *a, **k: None):
            fc.advance_triage(s, d)
        self.assertGreater(s["triage_seconds"], 0.0)
        self.assertEqual(s["active_seconds"], 0.0)


class StopLatencyTest(unittest.TestCase):
    """`halt` used to take up to poll_seconds (10 min) to be noticed, because
    the state re-read was welded to the expensive progress poll. Long enough to
    feel broken, and to invite killing the driver instead."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.state = self.dir / "state"
        self.state.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def _d(self):
        return dict(fc.DEFAULTS, stop_check_seconds=0.01, name="camp")

    def test_returns_none_when_nothing_asks_it_to_stop(self):
        s = fc.init_state("camp")
        with mock.patch.object(fc, "STATE_DIR", self.state), \
             mock.patch.object(fc, "GLOBAL_BRAKE", self.dir / "STOP"):
            fc.save_state(s)
            t0 = time.time()
            self.assertIsNone(fc.wait_for_stop(s, self._d(), 0.05))
            self.assertGreaterEqual(time.time() - t0, 0.04)

    def test_notices_a_halt_far_sooner_than_the_poll_interval(self):
        s = fc.init_state("camp")
        with mock.patch.object(fc, "STATE_DIR", self.state), \
             mock.patch.object(fc, "GLOBAL_BRAKE", self.dir / "STOP"):
            fc.save_state(s)
            halted = dict(s, status="halted")
            fc.save_state(halted)
            t0 = time.time()
            # Ask for a 600s wait, as production does; it must not take that.
            self.assertEqual(fc.wait_for_stop(s, self._d(), 600), "halted")
            self.assertLess(time.time() - t0, 1.0)

    def test_a_brake_set_mid_run_stops_it_too(self):
        """The brake is the stop you reach for when the box misbehaves; waiting
        out a poll interval for it defeats the purpose."""
        s = fc.init_state("camp")
        with mock.patch.object(fc, "STATE_DIR", self.state), \
             mock.patch.object(fc, "GLOBAL_BRAKE", self.dir / "STOP"):
            fc.save_state(s)
            (self.dir / "STOP").write_text("box is wedged")
            self.assertEqual(fc.wait_for_stop(s, self._d(), 600), "brake")
            self.assertEqual(s["status"], "halted")
            self.assertIn("box is wedged", s["halt_reason"])

    def test_stop_check_is_decoupled_from_the_progress_poll(self):
        """The two have very different costs: one stat() versus an HTTP round
        trip to the manager."""
        self.assertLess(fc.DEFAULTS["stop_check_seconds"],
                        fc.DEFAULTS["poll_seconds"])


class StopTest(unittest.TestCase):
    """The stop that does not assume a supervisor is alive.

    halt and brake are both flags a supervisor has to READ. When it is gone --
    killed by a launchctl bootout, say -- syz-manager keeps fuzzing detached,
    the campaign still reports "running" because nothing updates it, and the
    orphan holds /dev/pishi against the next campaign."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _state(self):
        s = fc.init_state("camp")
        s.update({"session_id": "sid1", "current_config": "/cfg/mine.cfg"})
        return s

    def test_matches_this_campaigns_manager_only(self):
        """A stop must never reach into an unrelated session."""
        table = [(1, "/bin/syz-manager -config /cfg/mine.cfg"),
                 (2, "/bin/syz-manager -config /cfg/other.cfg")]
        with mock.patch.object(fc, "running_processes",
                               lambda pat: table if "manager" in pat else []):
            managers, _ = fc.campaign_processes(self._state())
        self.assertEqual([p for p, _ in managers], [1])

    def test_matches_executors_by_binary_path_not_session_id(self):
        """A session id never appears in an executor's argv -- it is only the
        cwd. Matching on it found NOTHING, so stop reported "all processes gone"
        while two executors were still running, one of them unkillable and
        holding the coverage device."""
        exe = str(fc.REPO_ROOT / "bin" / "darwin_arm64" / "syz-executor")
        table = [(3, "%s runner 0 127.0.0.1 49182" % exe),
                 (4, "%s exec" % exe),
                 (5, "/somewhere/else/syz-executor exec")]
        with mock.patch.object(fc, "running_processes",
                               lambda pat: table if "executor" in pat else []):
            _, execs = fc.campaign_processes(self._state())
        self.assertEqual([p for p, _ in execs], [3, 4])   # 5 is not ours

    def test_no_config_matches_nothing(self):
        """Rather than matching every manager on the box."""
        s = fc.init_state("camp")
        with mock.patch.object(fc, "running_processes",
                               lambda pat: [(1, "syz-manager -config /a.cfg")]):
            managers, execs = fc.campaign_processes(s)
        self.assertEqual(managers, [])
        self.assertEqual(execs, [])

    def _run_stop(self, procs_over_time, **kw):
        """procs_over_time: list of (managers, executors) returned in sequence."""
        s = self._state()
        calls = {"session_stop": 0, "signals": []}
        seq = list(procs_over_time)

        def fake_procs(_s):
            return seq.pop(0) if len(seq) > 1 else seq[0]

        def fake_run(cmd, *a, **k):
            if isinstance(cmd, list) and "stop" in cmd:
                calls["session_stop"] += 1
                if kw.get("hang"):
                    raise fc.subprocess.TimeoutExpired(cmd, 1)
            return None

        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "campaign_processes", fake_procs), \
             mock.patch.object(fc, "proc_stat", lambda pid: kw.get("stat", "S")), \
             mock.patch.object(fc, "_signal",
                               lambda pid, sig, what: calls["signals"].append((pid, sig))), \
             mock.patch.object(fc.subprocess, "run", fake_run):
            rc = fc.cmd_stop("camp", grace=kw.get("grace", 0),
                             keep_agent=kw.get("keep_agent", True))
        return rc, calls, s

    def test_clean_stop_reports_success(self):
        rc, calls, s = self._run_stop([([], [])])
        self.assertEqual(rc, 0)
        self.assertEqual(calls["session_stop"], 1)
        self.assertEqual(calls["signals"], [])
        self.assertEqual(s["status"], "halted")

    def test_survivor_is_signalled_not_reported_as_stopped(self):
        """A graceful stop that silently did nothing is the failure this whole
        command exists to prevent."""
        alive = ([(46434, "syz-manager -config /cfg/mine.cfg")], [])
        rc, calls, _ = self._run_stop([alive])
        self.assertEqual(rc, 1)                       # loud, not a false success
        self.assertTrue(calls["signals"])
        self.assertIn(46434, [pid for pid, _ in calls["signals"]])

    def test_escalates_to_sigkill(self):
        alive = ([(46434, "syz-manager -config /cfg/mine.cfg")], [])
        _, calls, _ = self._run_stop([alive])
        sigs = [sig for _, sig in calls["signals"]]
        self.assertIn(signal.SIGINT, sigs)
        self.assertIn(signal.SIGKILL, sigs)


    def test_a_hung_graceful_stop_does_not_block_the_teardown(self):
        """One did: a scratch retire that could not rename fell back to walking
        65,000 directories it had no permission to delete."""
        alive = ([(46434, "syz-manager -config /cfg/mine.cfg")], [])
        rc, calls, _ = self._run_stop([alive], hang=True)
        self.assertEqual(calls["session_stop"], 1)
        self.assertTrue(calls["signals"])       # escalated instead of hanging


    def test_a_wedged_survivor_is_not_signalled_and_not_called_success(self):
        """SIGKILL cannot reach a STAT U process. Reporting success while it
        still holds the coverage device is the exact failure this command
        exists to prevent -- and it happened."""
        alive = ([(3958, "syz-executor exec")], [])
        rc, calls, _ = self._run_stop([alive], stat="U")
        self.assertEqual(rc, 1)                 # loud, not a false success
        self.assertEqual(calls["signals"], [])  # no futile signals

    def test_marks_halted_so_a_relaunch_exits(self):
        _, _, s = self._run_stop([([], [])])
        self.assertEqual(s["status"], "halted")
        self.assertTrue(s["halt_reason"])


class HangDetectionTest(unittest.TestCase):
    """The detector used to require exec_total to be READABLE, on both branches.
    A manager that stopped reporting -- which is what a bad hang looks like --
    could therefore never be declared hung: the worse the wedge, the more
    invisible it was. A box sat 38 minutes on one stuck program."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _supervise(self, infos, hang_after=1, stuck=None):
        """Run supervise against a scripted sequence of inspect() results."""
        s = fc.init_state("camp")
        s.update({"session_id": "sid", "current_config": "/x.cfg"})
        d = dict(fc.DEFAULTS, hang_after_seconds=hang_after, poll_seconds=0,
                 stop_check_seconds=0.01, name="camp")
        seq = list(infos)

        def fake_inspect(sid):
            return seq.pop(0) if len(seq) > 1 else seq[0]

        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "inspect", fake_inspect), \
             mock.patch.object(fc, "breaker", lambda *a: None), \
             mock.patch.object(fc, "quarantine_rotate_due", lambda st: False), \
             mock.patch.object(fc, "stuck_executor_seconds", lambda dd, sid=None: stuck), \
             mock.patch.object(fc, "session", lambda *a, **k: (0, "")):
            return fc.supervise(s, d, "sid", budget=10 ** 9)

    def test_unreadable_exec_total_is_a_hang(self):
        """The bug: this returned nothing and supervised forever."""
        alive = {"found": True, "pid_alive": True, "exec_total": None,
                 "run_started_epoch": time.time()}
        self.assertEqual(self._supervise([alive], hang_after=0), "hang")

    def test_frozen_exec_total_is_still_a_hang(self):
        alive = {"found": True, "pid_alive": True, "exec_total": 500,
                 "run_started_epoch": time.time()}
        self.assertEqual(self._supervise([alive, alive], hang_after=0), "hang")

    def test_progress_is_not_a_hang(self):
        """Advancing exec_total must reset the clock, or a healthy run would be
        killed the moment it exceeded hang_after."""
        base = {"found": True, "pid_alive": True, "run_started_epoch": time.time()}
        moving = [dict(base, exec_total=n) for n in (100, 200, 300)]
        # Budget expiry is the only other way out, so a non-hang shows as budget.
        s = fc.init_state("camp")
        s.update({"session_id": "sid", "current_config": "/x.cfg"})
        d = dict(fc.DEFAULTS, hang_after_seconds=9999, poll_seconds=0,
                 stop_check_seconds=0.01, name="camp")
        seq = list(moving)
        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "inspect",
                               lambda sid: seq.pop(0) if len(seq) > 1 else seq[0]), \
             mock.patch.object(fc, "breaker", lambda *a: None), \
             mock.patch.object(fc, "quarantine_rotate_due", lambda st: False), \
             mock.patch.object(fc, "stuck_executor_seconds", lambda dd, sid=None: None), \
             mock.patch.object(fc, "session", lambda *a, **k: (0, "")):
            self.assertEqual(fc.supervise(s, d, "sid", budget=0), "budget")

    def _healthy_run(self, execs, consec):
        s = fc.init_state("camp")
        s.update({"session_id": "sid", "current_config": "/x.cfg",
                  "consec_fast_crashes": consec})
        d = dict(fc.DEFAULTS, hang_after_seconds=9999, poll_seconds=600, name="camp")
        clock = [0.0]

        def fake_wait(st, dd, seconds):
            clock[0] += seconds

        alive = {"found": True, "pid_alive": True, "exec_total": execs,
                 "run_started_epoch": time.time(), "fuzz_started_epoch": time.time()}
        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "wait_for_stop", fake_wait), \
             mock.patch.object(fc, "budget_spent", lambda st, dd: clock[0]), \
             mock.patch.object(fc, "inspect", lambda sid: alive), \
             mock.patch.object(fc, "breaker", lambda *a: None), \
             mock.patch.object(fc, "quarantine_rotate_due", lambda st: False), \
             mock.patch.object(fc, "stuck_executor_seconds", lambda dd, sid=None: None), \
             mock.patch.object(fc, "session", lambda *a, **k: (0, "")):
            self.assertEqual(fc.supervise(s, d, "sid", budget=1200), "budget")
        return s

    def test_a_healthy_run_resets_the_crash_loop_counter(self):
        """Probation windows crash fast, then fuzzing runs healthily for 30 min;
        without a reset the windows added up to a crash-loop halt."""
        s = self._healthy_run(fc.DEFAULTS["crashloop_min_execs"], consec=9)
        self.assertEqual(s["consec_fast_crashes"], 0)

    def test_a_run_below_min_execs_keeps_the_crash_loop_counter(self):
        s = self._healthy_run(fc.DEFAULTS["crashloop_min_execs"] - 1, consec=9)
        self.assertEqual(s["consec_fast_crashes"], 9)

    def test_budget_wakes_at_the_deadline_not_the_next_poll(self):
        """A check that lands 54s short of the budget must not sleep a full
        600s poll: a 1h campaign ran to 1h09m that way."""
        s = fc.init_state("camp")
        s.update({"session_id": "sid", "current_config": "/x.cfg"})
        d = dict(fc.DEFAULTS, hang_after_seconds=9999, poll_seconds=600, name="camp")
        clock = [3546.0]
        waits = []

        def fake_wait(st, dd, seconds):
            waits.append(seconds)
            clock[0] += seconds
            return None

        alive = {"found": True, "pid_alive": True, "exec_total": 1,
                 "run_started_epoch": time.time(), "fuzz_started_epoch": time.time()}
        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "wait_for_stop", fake_wait), \
             mock.patch.object(fc, "budget_spent", lambda st, dd: clock[0]), \
             mock.patch.object(fc, "inspect", lambda sid: alive), \
             mock.patch.object(fc, "breaker", lambda *a: None), \
             mock.patch.object(fc, "quarantine_rotate_due", lambda st: False), \
             mock.patch.object(fc, "stuck_executor_seconds", lambda dd, sid=None: None), \
             mock.patch.object(fc, "session", lambda *a, **k: (0, "")):
            self.assertEqual(fc.supervise(s, d, "sid", budget=3600), "budget")
        # The first wait is the short startup poll (supervise has not yet seen
        # the first exec); the deadline still lands exactly, not a poll later.
        self.assertEqual(sum(waits), 54.0)
        self.assertLessEqual(max(waits), 54.0)

    def test_a_wedged_executor_is_a_hang_regardless_of_counters(self):
        """One `syz-executor exec` per program, so one alive for minutes is a
        syscall that never returned -- direct evidence, not an inference."""
        alive = {"found": True, "pid_alive": True, "exec_total": 1,
                 "run_started_epoch": time.time()}
        self.assertEqual(self._supervise([alive], hang_after=9999, stuck=2398),
                         "hang")


class BreakerTest(unittest.TestCase):
    """Area 2: which limits halt the campaign and which only move it on."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _supervise(self, info, s=None):
        s = s or fc.init_state("camp")
        s.update({"session_id": "sid", "current_config": "/x.cfg"})
        d = dict(fc.DEFAULTS, poll_seconds=600, name="camp")
        waits = []
        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "wait_for_stop",
                               lambda st, dd, sec: waits.append(sec)), \
             mock.patch.object(fc, "inspect", lambda sid: info), \
             mock.patch.object(fc, "breaker", lambda *a: None), \
             mock.patch.object(fc, "session", lambda *a, **k: (0, "")):
            return fc.supervise(s, d, "sid", budget=10 ** 9), waits

    def test_a_manager_dead_before_its_first_exec_is_a_startup_failure(self):
        dead = {"found": True, "pid_alive": False, "panic_evidence": False,
                "fuzz_started_epoch": None}
        outcome, waits = self._supervise(dead)
        self.assertEqual(outcome, "startup")
        # noticed at the startup poll, not after a whole 10-minute poll
        self.assertEqual(waits, [fc.DEFAULTS["startup_poll_seconds"]])

    def test_a_manager_that_fuzzed_then_died_is_still_a_hang(self):
        dead = {"found": True, "pid_alive": False, "panic_evidence": False,
                "fuzz_started_epoch": 123.0}
        self.assertEqual(self._supervise(dead)[0], "hang")

    def test_a_panic_before_the_first_exec_is_a_crash(self):
        dead = {"found": True, "pid_alive": False, "panic_evidence": True,
                "fuzz_started_epoch": None}
        self.assertEqual(self._supervise(dead)[0], "crash")

    def test_repeated_startup_failures_halt_with_the_reason(self):
        s = fc.init_state("camp")
        s.update({"startup_failures": 3,
                  "last_startup_error": "[FATAL] bind: address already in use"})
        with mock.patch.object(fc, "free_gb", lambda: 1e9):
            why = fc.breaker(s, dict(fc.DEFAULTS))
        self.assertIn("address already in use", why)

    def test_max_crashes_counts_one_config_not_the_campaign(self):
        s = fc.init_state("camp")
        s.update({"crashes": 50, "config_incidents": 3})
        d = dict(fc.DEFAULTS, max_crashes=20)
        with mock.patch.object(fc, "free_gb", lambda: 1e9):
            self.assertIsNone(fc.breaker(s, d))
        self.assertIsNone(fc.config_breaker(s, d))
        s["config_incidents"] = 20
        self.assertIn("max_crashes", fc.config_breaker(s, d))

    def test_advancing_resets_the_config_counters(self):
        s = fc.init_state("camp")
        s.update({"config_incidents": 20, "consec_fast_crashes": 4,
                  "startup_failures": 2, "crashes": 20})
        fc.advance_config(s)
        self.assertEqual((s["cursor"], s["config_incidents"], s["consec_fast_crashes"],
                          s["startup_failures"]), (1, 0, 0, 0))
        self.assertEqual(s["crashes"], 20)          # lifetime total kept

    def _run(self, s, items):
        d = dict(fc.DEFAULTS, name="camp",
                 items=[{"config": c, "max_hours": 1} for c in items])
        started = []

        def fake_ensure(st, cfg, dd=None):
            started.append(cfg)
            st["status"] = "halted"           # stop after one start
            raise RuntimeError("stop here")

        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "load_def", lambda n: d), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "breaker", lambda *a: None), \
             mock.patch.object(fc, "reconcile_boot", lambda *a: None), \
             mock.patch.object(fc, "reconcile_gap", lambda *a, **k: None), \
             mock.patch.object(fc, "results_commit", lambda *a, **k: None), \
             mock.patch.object(fc, "ensure_running", fake_ensure):
            fc.cmd_run("camp")
        return started

    def test_a_config_over_max_crashes_is_abandoned_and_the_next_runs(self):
        s = fc.init_state("camp")
        s["config_incidents"] = fc.DEFAULTS["max_crashes"]
        started = self._run(s, ["/a.cfg", "/b.cfg"])
        self.assertEqual(started, ["/b.cfg"])
        self.assertEqual([a["config"] for a in s["abandoned"]], ["/a.cfg"])

    def test_one_abandoned_item_among_others_ends_done(self):
        s = fc.init_state("camp")
        s["abandoned"] = [{"config": "/a.cfg", "reason": "x", "at": None}]
        s["items"] = {"a-1": {"config": "/a.cfg", "status": "abandoned", "reason": "max_crashes"},
                      "b-1": {"config": "/b.cfg", "status": "done", "reason": "max_hours"}}
        s["item_order"] = ["a-1", "b-1"]
        self.assertEqual(self._run(s, ["/a.cfg", "/b.cfg"]), [])
        self.assertEqual(s["status"], "done")   # a sample outcome, not a failure

    def test_every_item_abandoned_halts_as_max_crashes(self):
        s = fc.init_state("camp")
        s["abandoned"] = [{"config": "/a.cfg", "reason": "x", "at": None}]
        self.assertEqual(self._run(s, ["/a.cfg"]), [])
        self.assertEqual(s["status"], "halted")
        self.assertEqual(s["halt_reason"], "every item reached max_crashes")
        self.assertEqual(fc.halt_kind(s["halt_reason"]), "max_crashes")
        s["activity"] = "halted"
        self.assertEqual(fc.activity_word(s), "HALTED/MAX_CRASHES")

    def test_startup_failures_are_collected_and_halt_at_the_limit(self):
        log = self.dir / "run-20261009-093353.log"
        log.write_text("2026/10/09 09:33:55 serving rpc on tcp://49209\n"
                       "2026/10/09 09:33:55 [FATAL] failed to serve HTTP: listen tcp "
                       "127.0.0.1:56741: bind: address already in use\n")
        s = fc.init_state("camp")
        d = dict(fc.DEFAULTS, name="camp",
                 items=[{"config": "/a.cfg", "max_hours": 1}])
        dead = {"found": True, "pid_alive": False, "run_log": str(log),
                "run_started_epoch": 100.0, "last_activity_epoch": 102.0,
                "boot_epoch": 1}
        collected, retries = [], []

        def fake_ensure(st, cfg, dd=None):
            st.update({"session_id": "a", "current_config": cfg,
                       "run_prep_started": 99.0})

        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "load_def", lambda n: d), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "free_gb", lambda: 1e9), \
             mock.patch.object(fc, "reconcile_boot", lambda *a: None), \
             mock.patch.object(fc, "reconcile_gap", lambda *a, **k: None), \
             mock.patch.object(fc, "results_commit", lambda *a, **k: None), \
             mock.patch.object(fc, "ensure_running", fake_ensure), \
             mock.patch.object(fc, "supervise", lambda *a: "startup"), \
             mock.patch.object(fc, "inspect", lambda sid: dead), \
             mock.patch.object(fc, "wait_for_stop",
                               lambda st, dd, sec: retries.append(sec)), \
             mock.patch.object(fc, "session",
                               lambda *a, **k: collected.append(a) or (0, "")):
            fc.cmd_run("camp")
        self.assertEqual(s["status"], "halted")
        self.assertIn("address already in use", s["halt_reason"])
        self.assertEqual(collected.count(("collect", "a", "startup")), 3)
        self.assertEqual(len(retries), 2)               # no pause after the last
        self.assertEqual(s["hangs"], 0)                 # not filed as hangs
        self.assertEqual([i["kind"] for i in s["incidents"]], ["startup"] * 3)

    def _crash(self, s, execs, run_s=123.0, fuzz_s=3.0):
        t = 10_000.0
        fc.record_incident(s, dict(fc.DEFAULTS), "crash",
                           {"run_started_epoch": t, "fuzz_started_epoch": t + run_s - fuzz_s,
                            "last_activity_epoch": t + run_s, "boot_epoch": 1,
                            "exec_total": execs, "panic_evidence": True})

    def test_a_crash_after_a_long_compile_is_still_fast(self):
        """Two minutes of grammar compile, then a panic before anything ran:
        measured over the manager's life it read 123s and was never fast."""
        s = fc.init_state("camp")
        s["current_config"] = "/x.cfg"
        self._crash(s, execs=12)
        self.assertEqual(s["consec_fast_crashes"], 1)
        self.assertEqual(s["incidents"][-1]["fuzzed_seconds"], 3)
        self.assertEqual(s["config_incidents"], 1)

    def test_a_quick_real_bug_is_not_a_crash_loop(self):
        """The time window's false positive: a healthy run that panics 15s into
        fuzzing has executed hundreds of programs. It is a bug, not a loop."""
        s = fc.init_state("camp")
        s["current_config"] = "/x.cfg"
        s["consec_fast_crashes"] = 14
        self._crash(s, execs=650, run_s=45.0, fuzz_s=15.0)
        self.assertEqual(s["consec_fast_crashes"], 0)

    def test_no_stat_line_at_all_counts_as_fast(self):
        s = fc.init_state("camp")
        s["current_config"] = "/x.cfg"
        self._crash(s, execs=None)
        self.assertEqual(s["consec_fast_crashes"], 1)

    def test_fifteen_fast_crashes_halt(self):
        s = fc.init_state("camp")
        s["current_config"] = "/x.cfg"
        for _ in range(fc.DEFAULTS["crashloop_limit"]):
            self._crash(s, execs=0)
        with mock.patch.object(fc, "free_gb", lambda: 1e9):
            self.assertIn("crash loop", fc.breaker(s, dict(fc.DEFAULTS)))


class EtimeTest(unittest.TestCase):
    def test_parses_ps_elapsed_forms(self):
        self.assertEqual(fc._etime_seconds("04:59"), 299)
        self.assertEqual(fc._etime_seconds("38:35"), 2315)
        self.assertEqual(fc._etime_seconds("12:34:56"), 45296)
        self.assertEqual(fc._etime_seconds("1-02:03:04"), 93784)

    def test_garbage_is_none(self):
        for bad in ("", None, "abc", "1:2:x"):
            self.assertIsNone(fc._etime_seconds(bad), bad)

    def test_below_the_limit_is_not_stuck(self):
        ps = "ELAPSED COMMAND\n    00:02 /bin/syz-executor exec\n"
        with mock.patch.object(fc.subprocess, "run",
                               lambda *a, **k: type("R", (), {"stdout": ps})()):
            self.assertIsNone(fc.stuck_executor_seconds(dict(fc.DEFAULTS)))

    def test_above_the_limit_is_stuck(self):
        ps = "ELAPSED COMMAND\n    38:35 /bin/syz-executor exec\n"
        with mock.patch.object(fc.subprocess, "run",
                               lambda *a, **k: type("R", (), {"stdout": ps})()):
            self.assertEqual(fc.stuck_executor_seconds(dict(fc.DEFAULTS)), 2315)

    def test_another_sessions_stuck_exec_is_not_this_runs_hang(self):
        """smoke's leftover exec, stuck 38 minutes, made every logtest run read
        as hung 18s after it started -- a restart loop."""
        ps = ("ELAPSED COMMAND\n"
              "    38:35 /tmp/syz-exec-smoke.Fake_bsdB-2-0/syz-executor exec\n"
              "    00:03 /tmp/syz-exec-logtest.Fake_bsdB-1-0/syz-executor exec\n")
        with mock.patch.object(fc.subprocess, "run",
                               lambda *a, **k: type("R", (), {"stdout": ps})()):
            self.assertIsNone(fc.stuck_executor_seconds(dict(fc.DEFAULTS), "logtest.Fake_bsdB-1"))
            # ... while its own would count
            self.assertEqual(fc.stuck_executor_seconds(dict(fc.DEFAULTS), "smoke.Fake_bsdB-2"), 2315)

    def test_the_runner_process_is_not_an_exec(self):
        """`syz-executor runner` is long-lived by design; only `exec` is per-program."""
        ps = "ELAPSED COMMAND\n 20:03:09 /bin/syz-executor runner 0 127.0.0.1 49178\n"
        with mock.patch.object(fc.subprocess, "run",
                               lambda *a, **k: type("R", (), {"stdout": ps})()):
            self.assertIsNone(fc.stuck_executor_seconds(dict(fc.DEFAULTS)))


class BrakeTest(unittest.TestCase):
    """The file brake: the only stop that works on a box which panics its way
    through every relaunch, because it is checked before anything else runs."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.state = self.dir / "state"
        self.state.mkdir()

        self._run = mock.patch.object(fc, "RUN_DIR", self.state)
        self._run.start()

    def tearDown(self):
        self._run.stop()
        self._tmp.cleanup()

    def _patch(self):
        return (mock.patch.object(fc, "GLOBAL_BRAKE", self.dir / "STOP"),
                mock.patch.object(fc, "STATE_DIR", self.state))

    def test_no_brake_by_default(self):
        a, b = self._patch()
        with a, b:
            self.assertIsNone(fc.brake_held("camp"))

    def test_global_brake_stops_every_campaign(self):
        a, b = self._patch()
        with a, b:
            (self.dir / "STOP").write_text("boot loop\n")
            held = fc.brake_held("anything")
            self.assertIsNotNone(held)
            self.assertEqual(held[1], "boot loop")

    def test_per_campaign_brake_is_scoped(self):
        a, b = self._patch()
        with a, b:
            (self.state / "camp.brake").write_text("")
            self.assertIsNotNone(fc.brake_held("camp"))
            self.assertIsNone(fc.brake_held("other"))

    def test_reason_is_optional(self):
        a, b = self._patch()
        with a, b:
            (self.state / "camp.brake").touch()
            self.assertEqual(fc.brake_held("camp")[1], "")

    def test_run_halts_without_touching_the_box(self):
        """The brake must stop the driver BEFORE it reconciles or starts a
        session -- that is the whole point on a box in a panic loop."""
        a, b = self._patch()
        started = []
        with a, b, \
             mock.patch.object(fc, "load_def", lambda n: dict(fc.DEFAULTS, items=[], name=n)), \
             mock.patch.object(fc, "reconcile_boot", lambda *x: started.append("reconcile")), \
             mock.patch.object(fc, "ensure_running", lambda *x: started.append("start")):
            (self.dir / "STOP").write_text("halt now\n")
            fc.cmd_run("camp")
        self.assertEqual(started, [])
        s = json.loads((self.state / "camp.json").read_text())
        self.assertEqual(s["status"], "halted")
        self.assertIn("halt now", s["halt_reason"])

    def test_set_and_clear_round_trip(self):
        a, b = self._patch()
        with a, b:
            fc.cmd_brake("camp", reason="testing")
            self.assertIsNotNone(fc.brake_held("camp"))
            fc.cmd_brake("camp", clear=True)
            self.assertIsNone(fc.brake_held("camp"))

    def test_resume_refuses_while_braked(self):
        """Marking a braked campaign 'running' would look like it worked, and the
        next driver start would silently re-halt it."""
        a, b = self._patch()
        with a, b:
            (self.state / "camp.brake").write_text("still broken")
            with self.assertRaises(SystemExit):
                fc.cmd_resume("camp")


class StatusWatchTest(unittest.TestCase):
    """status -w exists to show movement. An absolute counter does not: 11.2M
    programs looks identical one refresh later whether the box is fuzzing hard
    or wedged."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_no_delta_without_a_previous_sample(self):
        self.assertEqual(fc._delta(100, None), "")

    def test_no_delta_when_nothing_moved(self):
        """A wedged manager must read as 'nothing changed', not as a 0 to parse."""
        self.assertEqual(fc._delta(100, 100), "")

    def test_delta_is_signed(self):
        self.assertIn("+25", fc._delta(125, 100))
        self.assertIn("-25", fc._delta(75, 100))

    def test_delta_tolerates_non_numeric(self):
        """exec_total is '-' before the manager reports; that must not raise."""
        self.assertEqual(fc._delta("n/a", 100), "")
        self.assertEqual(fc._delta(None, 100), "")

    def test_corpus_facts_none_when_absent(self):
        cfg = write_cfg(self.dir, {"workdir": str(self.dir / "nope")})
        self.assertIsNone(fc.corpus_facts(str(cfg)))

    def test_corpus_facts_none_without_a_workdir_key(self):
        cfg = write_cfg(self.dir, {"target": "darwin/arm64"})
        self.assertIsNone(fc.corpus_facts(str(cfg)))

    def test_corpus_facts_reports_an_existing_db(self):
        wd = self.dir / "wd"
        wd.mkdir()
        (wd / "corpus.db").write_bytes(b"x" * 128)
        cfg = write_cfg(self.dir, {"workdir": str(wd)})
        facts = fc.corpus_facts(str(cfg))
        self.assertEqual(facts["bytes"], 128)
        self.assertEqual(facts["workdir"], str(wd))

    def test_status_lines_returns_a_sample_for_the_next_call(self):
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "workdir": str(self.dir)})
        with mock.patch.object(fc, "STATE_DIR", self.dir / "state"), \
             mock.patch.object(fc, "load_def",
                               lambda n: dict(fc.DEFAULTS, items=[
                                   {"config": str(cfg), "max_hours": 1}],
                                   name=n)), \
             mock.patch.object(fc, "inspect", lambda sid: {"found": False}), \
             mock.patch.object(fc, "free_gb", lambda: 100.0):
            lines, sample = fc.status_lines("camp")
        self.assertIn("  name        : camp", lines)
        self.assertIn("crashes", sample)

    def test_status_says_when_a_config_starts_from_scratch(self):
        """A config IS a workdir, so re-running one resumes its corpus. Whether
        this run inherited anything must not have to be inferred from a log line
        that scrolled past hours ago."""
        cfg = write_cfg(self.dir, {"target": "darwin/arm64",
                                   "workdir": str(self.dir / "fresh")})
        s = fc.init_state("camp")
        s["current_config"] = str(cfg)
        with mock.patch.object(fc, "STATE_DIR", self.dir / "state"), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "load_def",
                               lambda n: dict(fc.DEFAULTS, items=[
                                   {"config": str(cfg), "max_hours": 1}],
                                   name=n)), \
             mock.patch.object(fc, "inspect", lambda sid: {"found": False}), \
             mock.patch.object(fc, "free_gb", lambda: 100.0):
            lines, _ = fc.status_lines("camp")
        self.assertTrue(any("starts from scratch" in ln for ln in lines))




class ConfigTriageFlagsTest(unittest.TestCase):
    """The crashing config's device settings must reach triage.

    A missing executor_name is silent and catastrophic: the driver refuses every
    IOServiceOpen, every later call is inert, and minimization reports "nothing
    reproduces" from a search that never touched the driver. Campaign
    drivers_260902 spent 25,461 probes that way.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_executor_name_is_carried(self):
        cfg = write_cfg(self.dir, {
            "executor_name": "bluetoothd",
            "kext_coverage": {"kext_id": 32, "kcov_device": "/dev/pishi"},
        })
        flags = fc.config_triage_flags(str(cfg))
        self.assertEqual(flags["executor_name"], "bluetoothd")
        self.assertEqual(flags["kext_id"], 32)
        self.assertEqual(flags["kcov_device"], "/dev/pishi")

    def test_absent_and_blank_names_are_omitted(self):
        for value in (None, "", "   "):
            body = {"kext_coverage": {"kext_id": 1}}
            if value is not None:
                body["executor_name"] = value
            flags = fc.config_triage_flags(str(write_cfg(self.dir, body)))
            self.assertNotIn("executor_name", flags, value)

    def test_unreadable_config_yields_no_flags(self):
        bad = self.dir / "broken.cfg"
        bad.write_text("{ not json")
        self.assertEqual(fc.config_triage_flags(str(bad)), {})


class ExhaustedSignatureTest(unittest.TestCase):
    """A search that reproduced NOTHING must not be repeated.

    Signature b2db82ffad422697 was triaged three times in a row -- 6,657 / 6,093 /
    8,557 probes -- because nothing recorded that the previous attempt had already
    exhausted the whole search space without a single reproduction.
    """

    def _state(self, **over):
        s = {"name": "c", "exhausted_sigs": [], "suppressed_sigs": [],
             "current_config": None, "triage_bug_sig": None}
        s.update(over)
        return s

    def test_exhausted_signature_is_not_retriaged(self):
        s = self._state(exhausted_sigs=["deadbeef"])
        with mock.patch.object(fc, "latest_panic_signature", return_value="deadbeef"), \
             mock.patch.object(fc, "route_bug_registry"), \
             mock.patch.object(fc, "quarantine_decide") as decide, \
             mock.patch.object(fc, "begin_triage") as begin:
            self.assertFalse(fc.handle_crash(s, {}, {"panics": []}))
        decide.assert_not_called()
        begin.assert_not_called()

    def test_fresh_signature_still_triages(self):
        s = self._state()
        with mock.patch.object(fc, "latest_panic_signature", return_value="cafe"), \
             mock.patch.object(fc, "route_bug_registry"), \
             mock.patch.object(fc, "quarantine_decide", return_value="triage"), \
             mock.patch.object(fc, "begin_triage", return_value=True) as begin:
            self.assertTrue(fc.handle_crash(s, {}, {"panics": []}))
        begin.assert_called_once()

    def test_forget_exhausted_clears_one_and_all(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(fc, "STATE_DIR", Path(td)):
                s = self._state(exhausted_sigs=["aa", "bb"])
                with mock.patch.object(fc, "load_state", return_value=s), \
                     mock.patch.object(fc, "save_state"):
                    fc.cmd_forget_exhausted("c", "aa")
                    self.assertEqual(s["exhausted_sigs"], ["bb"])
                    fc.cmd_forget_exhausted("c")
                    self.assertEqual(s["exhausted_sigs"], [])


class LogsTest(unittest.TestCase):
    """campaign-planning.md §6: one decisions log per campaign, tagged with the
    item; every subprocess writes its own file beside what it works on."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name).resolve()

    def tearDown(self):
        fc._close_coord_log()
        fc.set_log_tag(None)
        self._tmp.cleanup()

    def test_under_launchd_a_decision_goes_to_the_decisions_log_only_tagged(self):
        logf = self.dir / "campaign.log"
        with mock.patch.object(fc, "coord_log_path", lambda n: logf):
            fc.open_coord_log("c")
        fc.set_log_tag("Fake_bsdA-2")
        out = io.StringIO()                       # not a terminal, like launchd's file
        with contextlib.redirect_stdout(out):
            fc.log("crash -> triage t3")
        self.assertEqual(out.getvalue(), "")
        self.assertIn("[Fake_bsdA-2] crash -> triage t3", logf.read_text())

    def test_without_a_decisions_log_a_line_still_prints(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            fc.log("hello")
        self.assertIn("hello", out.getvalue())

    def test_session_output_goes_to_the_item_and_a_failure_tail_to_the_decisions_log(self):
        fc.set_log_tag("a-1", self.dir / "item")
        lines = []
        fake = mock.Mock(returncode=1)

        def run(cmd, stdout=None, stderr=None):
            stdout.write("starting\n[FATAL] bad config syzkaller param\n")
            return fake
        with mock.patch.object(fc.subprocess, "run", run), \
             mock.patch.object(fc, "log", lines.append):
            self.assertEqual(fc.session("start", "x.cfg")[0], 1)
        self.assertIn("[FATAL] bad config", (self.dir / "item" / "session.log").read_text())
        self.assertTrue(any("FATAL" in ln for ln in lines), lines)

    def test_log_files_picks_the_right_file(self):
        item = {"id": "a-1", "config": "/c/A.cfg"}
        d = {"layout": "plan", "items": [item]}
        idir = self.dir / "campaigns" / "c" / "A" / "a-1"
        res = idir / "workdir" / "results"
        res.mkdir(parents=True)
        for n in ("run-20261027-100000.log", "run-20261027-120000.log",
                  "executor-20261027-100000-0.log", "executor-20261027-120000-0.log"):
            (res / n).write_text("x")
        job = idir / "triage" / "t2"
        job.mkdir(parents=True)
        with mock.patch.object(fc, "CAMPAIGN_DIR", self.dir / "campaigns"), \
             mock.patch.object(fc, "REPO_ROOT", self.dir), \
             mock.patch.object(fc, "load_def", lambda n: d), \
             mock.patch.object(fc, "load_state", lambda n: {"current_item": "a-1"}), \
             mock.patch.object(fc, "is_plan_layout", lambda n: True):
            self.assertEqual(fc.log_files("c"), [self.dir / "campaigns" / "c" / "campaign.log"])
            self.assertEqual(fc.log_files("c", kind="manager"), [res / "run-20261027-120000.log"])
            self.assertEqual(fc.log_files("c", kind="executor"),
                             [res / "executor-20261027-120000-0.log"])      # the last run's only
            self.assertEqual(fc.log_files("c", item_id="a-1"), [idir / "session.log"])
            self.assertEqual(fc.log_files("c", triage_job="t2", kind="probes"), [job / "probes.log"])
            with self.assertRaises(ValueError):
                fc.log_files("c", kind="probes")                            # needs --triage


class BoxRunnerTest(unittest.TestCase):
    """The box runner runs the queue's head to its end, records it, takes the
    next; it stops the box only on a halt the next campaign would repeat."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name).resolve()
        (self.dir / "campaigns").mkdir()
        self.states = {}
        self.ran = []
        self._patches = [mock.patch.object(fc, "CAMPAIGN_DIR", self.dir / "campaigns"),
                         mock.patch.object(fc, "RUN_DIR", self.dir / "run"),
                         mock.patch.object(fc, "GLOBAL_BRAKE", self.dir / "STOP"),
                         mock.patch.object(fc, "_load_def", lambda n: {"items": []}),
                         mock.patch.object(fc, "load_state",
                                           lambda n: dict(self.states.get(n, {"status": "new"}))),
                         # the real one reads this machine's process table
                         mock.patch.object(fc, "box_busy", lambda: []),
                         mock.patch.object(fc, "log", lambda m: None)]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        self._tmp.cleanup()

    def _queue(self, *names):
        for n in names:
            fc.boxqueue.add(fc.queue_path(), n)

    def _ends(self, outcomes):
        """A cmd_run that ends each campaign as `outcomes` says."""
        def run(name):
            self.ran.append(name)
            self.states[name] = outcomes[name]
        return run

    def test_the_box_moves_on_after_done_and_operator_halts_and_stops_on_a_box_fault(self):
        self._queue("a", "b", "c", "d")
        outcomes = {"a": {"status": "done"},
                    "b": {"status": "halted", "halt_reason": "halted by user"},
                    "c": {"status": "halted", "halt_reason": "low disk (3.0GB free < 20.0GB)"},
                    "d": {"status": "done"}}
        with mock.patch.object(fc, "cmd_run", self._ends(outcomes)):
            fc.cmd_run_box()
        self.assertEqual(self.ran, ["a", "b", "c"])          # stopped before d
        q = fc.boxqueue.load(fc.queue_path())
        self.assertEqual(q["queue"], ["c", "d"])              # c stays at the head
        self.assertEqual([(h["name"], h["status"]) for h in q["history"]],
                         [("a", "done"), ("b", "halted")])

    def test_a_halted_head_stops_the_box_without_running_it(self):
        self._queue("a", "b")
        self.states["a"] = {"status": "halted", "halt_reason": "crash loop (15 crashes ...)"}
        with mock.patch.object(fc, "cmd_run", self._ends({})):
            fc.cmd_run_box()
        self.assertEqual(self.ran, [])

    def test_a_campaign_that_cannot_be_read_is_dropped_and_the_next_runs(self):
        self._queue("gone", "a")

        def load(n):
            if n == "gone":
                raise ValueError("no campaign 'gone'")
            return {"items": []}
        with mock.patch.object(fc, "_load_def", load), \
             mock.patch.object(fc, "cmd_run", self._ends({"a": {"status": "done"}})), \
             mock.patch.object(fc.time, "sleep", side_effect=StopIteration):
            with self.assertRaises(StopIteration):            # queue empty: it waits
                fc.cmd_run_box()
        self.assertEqual(self.ran, ["a"])
        self.assertEqual([(h["name"], h["status"]) for h in
                          fc.boxqueue.load(fc.queue_path())["history"]],
                         [("gone", "error"), ("a", "done")])

    def test_a_driver_that_returns_without_ending_its_campaign_stops_the_box(self):
        self._queue("a", "b")
        with mock.patch.object(fc, "cmd_run", self._ends({"a": {"status": "running"}})):
            fc.cmd_run_box()
        self.assertEqual(self.ran, ["a"])                     # no spin on a

    def test_the_box_waits_while_another_campaign_drives_it(self):
        self._queue("a")
        busy = [[("supervisor", 41, "python3 fuzz-campaign.py run smoke")],
                [("syz-manager", 42, "syz-manager -config /t/campaigns/a/A/a-1/x.cfg")]]
        with mock.patch.object(fc, "box_busy", lambda: busy.pop(0) if busy else []), \
             mock.patch.object(fc.time, "sleep", lambda s: None), \
             mock.patch.object(fc, "cmd_run", self._ends({"a": {"status": "done"}})) as run:
            with mock.patch.object(fc.boxqueue, "head", side_effect=["a", "a", None]):
                with self.assertRaises(StopIteration):     # 3rd head(): mock exhausted
                    fc.cmd_run_box()
        # waited once for smoke's supervisor; its own leftover manager did not block
        self.assertEqual(self.ran, ["a"])
        self.assertEqual(busy, [])

    def test_queue_ls_says_what_happens_to_each_campaign(self):
        self.assertTrue(fc.queue_lines({"queue": [], "history": []})[0].startswith("queue -- empty"))
        self._queue("a", "b")
        (self.dir / "campaigns" / "a").mkdir()
        (self.dir / "campaigns" / "a" / "campaign.json").write_text("{}")
        q = fc.boxqueue.load(fc.queue_path())
        q["history"] = [{"name": "old", "ended": None, "status": "done", "reason": None}]
        with mock.patch.object(fc, "box_busy",
                               lambda: [("supervisor", 41, "python3 fuzz-campaign.py run smoke")]):
            text = "\n".join(fc.queue_lines(q))
        self.assertIn("next: waits for the box (busy: supervisor pid 41)", text)
        self.assertIn("after a", text)                  # b's line
        self.assertIn("missing", text)                  # b has no campaign folder
        self.assertIn("recently ended", text)
        self.states["a"] = {"status": "running"}
        self.assertIn("running now", "\n".join(fc.queue_lines(q)))

    # --- fresh boot ----------------------------------------------------------

    class _Rebooted(Exception):
        """The box went down: shutdown takes the runner with it."""

    def _fresh(self, reboot_rc=0, boot=1000.0):
        """Patches for a campaign "a" with fresh_boot: the reboot command (its
        calls recorded in self.reboots) and the boot time."""
        self.reboots = []

        def run(cmd, **kw):
            self.reboots.append(cmd)
            return types.SimpleNamespace(returncode=reboot_rc, stdout="")

        def sleep(s):
            if self.reboots and reboot_rc == 0:
                raise self._Rebooted()         # the box goes down during the wait

        return [mock.patch.object(fc, "_load_def", lambda n: {"items": [], "fresh_boot": True}),
                mock.patch.object(fc.subprocess, "run", run),
                mock.patch.object(fc.time, "sleep", sleep),
                mock.patch.object(fc, "boot_epoch", lambda: boot)]

    def test_a_fresh_boot_campaign_reboots_once_then_starts_on_the_new_boot(self):
        self._queue("a")
        with contextlib.ExitStack() as st:
            for p in self._fresh(boot=1000.0):
                st.enter_context(p)
            st.enter_context(mock.patch.object(fc, "cmd_run", self._ends({})))
            with self.assertRaises(self._Rebooted):
                fc.cmd_run_box()
        self.assertEqual(self.ran, [])                            # not started on the old boot
        self.assertEqual(self.reboots, [fc.tri.REBOOT_CMD])
        marker = json.loads(fc.fresh_boot_marker("a").read_text())
        self.assertEqual(marker["result"], "rebooting")
        # After the reboot the agent relaunches: the boot is later than the request.
        with contextlib.ExitStack() as st:
            for p in self._fresh(boot=marker["asked"] + 60):
                st.enter_context(p)
            st.enter_context(mock.patch.object(fc, "cmd_run", self._ends({"a": {"status": "done"}})))
            st.enter_context(mock.patch.object(fc.boxqueue, "head", side_effect=["a", None]))
            st.enter_context(mock.patch.object(fc.time, "sleep", side_effect=StopIteration))
            with self.assertRaises(StopIteration):                # queue empty: it waits
                fc.cmd_run_box()
        self.assertEqual(self.ran, ["a"])
        self.assertEqual(self.reboots, [])                        # no second reboot

    def test_a_refused_reboot_starts_the_campaign_on_this_boot(self):
        self._queue("a")
        with contextlib.ExitStack() as st:
            for p in self._fresh(reboot_rc=1):
                st.enter_context(p)
            st.enter_context(mock.patch.object(fc, "cmd_run", self._ends({"a": {"status": "done"}})))
            st.enter_context(mock.patch.object(fc.boxqueue, "head", side_effect=["a", "a", None]))
            with self.assertRaises(StopIteration):
                fc.cmd_run_box()
        self.assertEqual(self.reboots, [fc.tri.REBOOT_CMD])       # tried once, not in a loop
        self.assertEqual(self.ran, ["a"])
        self.assertEqual(json.loads(fc.fresh_boot_marker("a").read_text())["result"], "failed")

    def test_a_campaign_resuming_after_a_panic_does_not_reboot(self):
        self._queue("a")
        self.states["a"] = {"status": "running"}
        with contextlib.ExitStack() as st:
            for p in self._fresh():
                st.enter_context(p)
            st.enter_context(mock.patch.object(fc, "cmd_run", self._ends({"a": {"status": "done"}})))
            st.enter_context(mock.patch.object(fc.boxqueue, "head", side_effect=["a", None]))
            st.enter_context(mock.patch.object(fc.time, "sleep", side_effect=StopIteration))
            with self.assertRaises(StopIteration):
                fc.cmd_run_box()
        self.assertEqual(self.reboots, [])
        self.assertEqual(self.ran, ["a"])

    def test_the_box_does_not_reboot_while_another_tool_holds_the_device(self):
        self._queue("a")
        busy = [[("syz-gramcov", 7, "/u/fuzz-eval/syz-gramcov -config x.cfg")]]
        seen_busy = []
        with contextlib.ExitStack() as st:
            for p in self._fresh(reboot_rc=1):
                st.enter_context(p)
            st.enter_context(mock.patch.object(
                fc, "box_busy", lambda: (seen_busy.append(len(busy)), busy.pop(0) if busy else [])[1]))
            st.enter_context(mock.patch.object(fc, "cmd_run", self._ends({"a": {"status": "done"}})))
            st.enter_context(mock.patch.object(fc.boxqueue, "head", side_effect=["a", "a", "a", None]))
            with self.assertRaises(StopIteration):
                fc.cmd_run_box()
        # first pass waited on syz-gramcov; the reboot was only tried once it was gone
        self.assertEqual(seen_busy[0], 1)
        self.assertEqual(self.reboots, [fc.tri.REBOOT_CMD])
        self.assertEqual(self.ran, ["a"])

    def test_the_global_brake_stops_the_box_before_anything_runs(self):
        self._queue("a")
        (self.dir / "STOP").write_text("")
        with mock.patch.object(fc, "cmd_run", self._ends({})):
            fc.cmd_run_box()
        self.assertEqual(self.ran, [])

    def test_resume_queues_the_campaign_right_after_the_running_one(self):
        self._queue("a", "b")
        self.states["a"] = {"status": "running"}
        with mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "_set_status", lambda *a, **k: None), \
             contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_resume("c")
        self.assertEqual(fc.boxqueue.load(fc.queue_path())["queue"], ["a", "c", "b"])

    def test_nothing_goes_in_front_of_the_running_campaign(self):
        self._queue("a", "b")
        self.states["a"] = {"status": "running"}
        (self.dir / "campaigns" / "c").mkdir()
        (self.dir / "campaigns" / "c" / "campaign.json").write_text("{}")
        with mock.patch.object(fc, "load_def", lambda n: {"layout": "plan"}), \
             contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_queue("add", "c", 0)
            fc.cmd_queue("mv", "b", 0)
        self.assertEqual(fc.boxqueue.load(fc.queue_path())["queue"], ["a", "b", "c"])


class NewPlanTest(unittest.TestCase):
    """`new` writes a plan that references hand-written configs; `plan check`
    renders it; `install` freezes it. Device flags for triage are gone: the
    effective config carries them."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        # resolved: on macOS the temp dir is a /var -> /private/var symlink, and
        # `new` stores resolved config paths
        self.dir = Path(self._tmp.name).resolve()
        (self.dir / "campaigns").mkdir()
        self._patches = [mock.patch.object(fc, "CAMPAIGN_DIR", self.dir / "campaigns"),
                         mock.patch.object(fc, "STATE_DIR", self.dir / "state"),
                         mock.patch.object(fc, "RUN_DIR", self.dir / "run"),
                         mock.patch.object(fc, "BOX_PATH", self.dir / "box.json"),
                         mock.patch.object(fc, "log", lambda m: None)]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        self._tmp.cleanup()

    def _cfg(self, stem, **extra):
        body = dict({"enable_syscalls": ["syz_IOServiceOpen$X_C", "syz_IOConnectCallMethod$X_C_0"],
                     "kext_coverage": {"kext_id": 2}, "executor_name": "x"}, **extra)
        p = self.dir / ("%s.cfg" % stem)
        p.write_text(json.dumps(body))
        return str(p)

    def test_new_creates_the_campaign_with_repeats_and_no_triage_block(self):
        cfg = self._cfg("AppleX_gram")
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_new("c", [cfg], 1.5, repeat=2, max_crashes=7)
        cdir = self.dir / "campaigns" / "c"
        plan = json.loads((cdir / "campaign.json").read_text())
        self.assertEqual([it["config"] for it in plan["items"]], [cfg, cfg])
        self.assertEqual(json.loads((cdir / "state.json").read_text())["status"], "new")
        self.assertTrue((cdir / "README.md").exists())
        self.assertEqual(fc.load_def("c")["layout"], "plan")
        self.assertEqual([it["id"] for it in fc.load_def("c")["items"]], ["AppleX_gram-1", "AppleX_gram-2"])
        self.assertEqual(plan["defaults"]["max_hours"], 1.5)
        self.assertEqual(plan["limits"], {"max_crashes": 7})     # only what was given
        self.assertNotIn("triage", plan)
        self.assertFalse(plan["defaults"]["reuse_known_culprits"])
        # ids are written out, so inserting an entry later cannot move them
        self.assertEqual([it["id"] for it in plan["items"]], ["AppleX_gram-1", "AppleX_gram-2"])

    def test_new_refuses_a_config_that_would_fuzz_every_syscall(self):
        empty = self._cfg("AppleX_empty", enable_syscalls=[])
        with contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            fc.cmd_new("c", [empty], 1.0)
        self.assertIn("every syscall", err.getvalue())
        self.assertFalse((self.dir / "campaigns" / "c").exists())     # nothing written
        with contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            fc.cmd_new("c", [str(fc.BOX_PATH)], 1.0)
        self.assertIn("box.json", err.getvalue())

    def test_load_def_is_the_campaign_itself_with_the_runner_settings_resolved(self):
        cfg = self._cfg("AppleX_gram")
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_new("c", [cfg], 1.5, clock="wall", max_crashes=7,
                       reuse_known_culprits=True)
        d = fc.load_def("c")
        # one shape: what campaign.json says stays where it says it
        self.assertEqual(d["clock"], "wall")
        self.assertEqual(fc.budget_clock(d), "wall")
        self.assertEqual(d["items"][0]["max_hours"], 1.5)
        self.assertNotIn("budget_seconds", d["items"][0])
        self.assertEqual(fc.budget_seconds(d["items"][0]), 5400.0)
        self.assertIs(d["defaults"]["reuse_known_culprits"], True)
        self.assertNotIn("budget_clock", d)
        # the runner's settings: DEFAULTS, overridden by the campaign's limits
        self.assertEqual(d["max_crashes"], 7)
        self.assertEqual(d["poll_seconds"], fc.DEFAULTS["poll_seconds"])

    def test_a_commented_config_is_readable_and_keeps_its_triage_flags(self):
        # syz-manager allows whole-line # comments; read_json does not, and
        # doctor called every commented config "unreadable".
        p = self.dir / "Fake_c.cfg"
        p.write_text('# why this config exists\n{"enable_syscalls": ["getpid"],\n'
                     '# the kext\n "kext_coverage": {"kext_id": 4}, "executor_name": "x"}\n')
        self.assertIsNone(fc.read_json(p))
        self.assertEqual(fc.read_cfg(p)["enable_syscalls"], ["getpid"])
        self.assertEqual(fc.config_triage_flags(str(p)), {"kext_id": 4, "executor_name": "x"})
        self.assertIsNone(fc.read_cfg(self.dir / "missing.cfg"))
        (self.dir / "bad.cfg").write_text("{not json")
        self.assertIsNone(fc.read_cfg(self.dir / "bad.cfg"))

    def test_an_edit_is_picked_up_and_a_bad_one_keeps_the_last_good(self):
        cfg = self._cfg("AppleX_gram")
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_new("c", [cfg], 1.0, repeat=2)
        path = self.dir / "campaigns" / "c" / "campaign.json"
        d = fc.load_def("c")
        s = {"items": {"AppleX_gram-1": {"status": "running"},
                       "AppleX_gram-2": {"status": "pending"}}}
        camp = json.loads(path.read_text())
        # an appended item shows up
        camp["items"].append({"config": cfg, "id": "AppleX_gram-3", "max_hours": 2})
        path.write_text(json.dumps(camp))
        d = fc.reload_def("c", d, s)
        self.assertEqual([it["id"] for it in d["items"]],
                         ["AppleX_gram-1", "AppleX_gram-2", "AppleX_gram-3"])
        # a half-saved edit keeps the last good definition, and says so once
        path.write_text('{"name": "c", "items": [')
        self.assertIs(fc.reload_def("c", d, s), d)
        self.assertIn("bad JSON", s["def_error"])
        # dropping the running item is refused the same way
        camp["items"] = camp["items"][1:]
        path.write_text(json.dumps(camp))
        self.assertIs(fc.reload_def("c", d, s), d)
        self.assertIn("drops the running item AppleX_gram-1", s["def_error"])
        # fixed: loads again, and the error is cleared
        camp["items"].insert(0, {"config": cfg, "id": "AppleX_gram-1"})
        path.write_text(json.dumps(camp))
        self.assertEqual(len(fc.reload_def("c", d, s)["items"]), 3)
        self.assertNotIn("def_error", s)

    def test_a_campaign_from_before_the_rename_is_read_from_plan_json(self):
        cfg = self._cfg("AppleX_gram")
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_new("c", [cfg], 2.0)
        cdir = self.dir / "campaigns" / "c"
        (cdir / "campaign.json").rename(cdir / "plan.json")
        self.assertEqual(fc.campaign_path("c"), cdir / "plan.json")
        self.assertEqual(fc.load_def("c")["layout"], "plan")
        self.assertEqual(fc.load_def("c")["items"][0]["max_hours"], 2.0)
        # both present (should not happen): campaign.json is the one read
        (cdir / "campaign.json").write_text((cdir / "plan.json").read_text())
        self.assertEqual(fc.campaign_path("c"), cdir / "campaign.json")

    def test_a_legacy_definition_is_read_in_the_campaign_shape(self):
        cfg = self._cfg("AppleX_gram")
        cfg2 = self._cfg("AppleX_sel")
        (self.dir / "campaigns" / "old.json").write_text(json.dumps(
            {"configs": [cfg, {"config": cfg2, "budget_hours": 3}], "budget_hours": 2,
             "budget_clock": "fuzz", "max_crashes": 5, "poll_seconds": 60,
             "triage": {"kext_id": 2}, "loop": True}))
        d = fc.load_def("old")
        self.assertEqual(d["layout"], "legacy")
        self.assertEqual(d["clock"], "fuzz")
        self.assertEqual([it["max_hours"] for it in d["items"]], [2, 3])
        self.assertEqual([it["id"] for it in d["items"]], ["AppleX_gram-1", "AppleX_sel-1"])
        # its runner overrides are limits now, and resolved like any campaign's
        self.assertEqual(d["limits"]["poll_seconds"], 60)
        self.assertEqual((d["max_crashes"], d["poll_seconds"]), (5, 60))
        self.assertEqual(d["triage"], {"kext_id": 2})
        self.assertNotIn("loop", d["limits"])

    def test_plan_check_shows_drift_and_strict_fails_on_it(self):
        (self.dir / "box.json").write_text(json.dumps({"procs": 1, "target": "darwin/arm64"}))
        cfg = self._cfg("AppleX_gram", procs=2)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            fc.cmd_new("c", [cfg], 1.0)
        self.assertIn("procs", buf.getvalue())
        self.assertIn("AppleX_gram-1", buf.getvalue())
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            fc.cmd_plan_check("c", strict=True)

    def test_a_campaign_is_not_created_twice_and_copy_copies_another(self):
        cfg = self._cfg("AppleX_gram")
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_new("c", [cfg], 12.0, description="first run", watch_window=False)
            with self.assertRaises(SystemExit):
                fc.cmd_new("c", [cfg], 1.0)                 # exists: refused
            fc.cmd_new("c2", [], copy="c", repeat=1)         # same experiment, new name
            # a flag given alongside --copy wins, even one equal to its default
            fc.cmd_new("c3", [], copy="c", max_hours=fc.planlib.DEFAULTS["max_hours"])
        plan2 = json.loads((self.dir / "campaigns" / "c2" / "campaign.json").read_text())
        self.assertEqual([it["config"] for it in plan2["items"]], [cfg])
        self.assertEqual(plan2["name"], "c2")
        self.assertEqual(plan2["description"], "copy of c: first run")
        self.assertEqual(plan2["defaults"]["max_hours"], 12.0)    # --copy keeps the original's
        self.assertIs(plan2["watch_window"], False)              # ... all of it
        plan3 = json.loads((self.dir / "campaigns" / "c3" / "campaign.json").read_text())
        self.assertEqual(plan3["defaults"]["max_hours"], fc.planlib.DEFAULTS["max_hours"])
        self.assertIs(plan3["watch_window"], False)
        self.assertIs(plan2["fresh_boot"], False)                 # opt-in: off by default
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_new("c4", [], copy="c", fresh_boot=True)
            fc.cmd_new("c5", [], copy="c4", fresh_boot=False)     # --no-fresh-boot wins over the copy
        self.assertIs(json.loads((self.dir / "campaigns" / "c4" / "campaign.json").read_text())["fresh_boot"], True)
        self.assertIs(json.loads((self.dir / "campaigns" / "c5" / "campaign.json").read_text())["fresh_boot"], False)
        # A campaign re-created under an old name must not inherit that one's
        # marker, or its fresh boot is silently skipped.
        marker = fc.fresh_boot_marker("c6")
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(json.dumps({"asked": 1, "result": "failed"}))
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_new("c6", [], copy="c", fresh_boot=True)
        self.assertFalse(marker.exists())
        # legacy campaigns are read-only: install refuses, status still reads them
        (self.dir / "campaigns" / "old.json").write_text(json.dumps({"configs": [cfg]}))
        with self.assertRaises(SystemExit):
            fc.require_campaign("old")
        self.assertEqual(fc.load_def("old")["layout"], "legacy")

    def test_the_readme_carries_the_description_and_keeps_your_notes(self):
        cfg = self._cfg("AppleX_gram")
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_new("c", [cfg], 1.0, description="Does grammar X beat Y on FDE?")
        self.assertEqual(json.loads((self.dir / "campaigns" / "c" / "campaign.json").read_text())["description"],
                         "Does grammar X beat Y on FDE?")
        readme = self.dir / "campaigns" / "c" / "README.md"
        text = readme.read_text()
        self.assertTrue(text.startswith("# c\n\nDoes grammar X beat Y on FDE?\n"))
        self.assertIn("| AppleX_gram-1 |", text)
        self.assertIn("## Results", text)
        # the operator writes; a regeneration touches only the generated block
        readme.write_text(text.replace("## Results\n", "## Results\n\n3 bugs, see BUG-0007.\n")
                          .replace("## Notes\n", "## Notes\n\nbox rebooted twice by hand.\n"))
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_readme("c")
        text2 = readme.read_text()
        self.assertIn("3 bugs, see BUG-0007.", text2)
        self.assertIn("box rebooted twice by hand.", text2)
        self.assertEqual(text2.count(fc.README_BEGIN), 1)
        self.assertEqual(text2.count(fc.README_END), 1)

    def test_the_readme_gets_the_outcome_when_items_end_and_when_the_campaign_does(self):
        cfg = self._cfg("AppleX_gram")
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_new("c", [cfg, cfg], 1.0)
        s = fc.load_state("c")
        fc.ensure_items(s, fc.load_def("c"))
        s["items"]["AppleX_gram-1"]["status"] = "running"
        s.update(active_seconds=3600.0, crashes=2, exec_by_config={"c.AppleX_gram-1": 123456},
                 bb_covered={"c.AppleX_gram-1": 77},
                 incidents=[{"item": "AppleX_gram-1", "kind": "crash", "bug_ids": ["BUG-0007"]},
                            {"item": "AppleX_gram-1", "kind": "crash", "bug_ids": ["BUG-0007"]}])
        with mock.patch.object(fc, "log", lambda m: None):
            fc.end_item(s, "AppleX_gram-1", "max_hours")        # refreshes the README
        rec = s["items"]["AppleX_gram-1"]
        self.assertEqual((rec["clocks"]["active_seconds"], rec["crashes"], rec["bug_ids"]),
                         (3600, 2, ["BUG-0007"]))
        text = (self.dir / "campaigns" / "c" / "README.md").read_text()
        self.assertIn("**Outcome** (running", text)
        self.assertIn("| AppleX_gram-1 | done (max_hours) | %s | 123,456 | 77 | 2 | 0 | BUG-0007 |"
                      % fc.fmt_hms(3600), text)
        self.assertNotIn("| AppleX_gram-2 |", text.split("**Outcome**")[1])   # pending: not yet a row
        s["status"], s["halt_reason"] = "halted", "halted by user"
        fc.save_state(s)                                          # terminal: refreshed again
        text = (self.dir / "campaigns" / "c" / "README.md").read_text()
        self.assertIn("**Outcome** (halted", text)
        self.assertIn("Halt reason: halted by user.", text)

    def test_the_campaign_keeps_its_own_bug_log_and_the_readme_lists_its_bugs(self):
        cfg = self._cfg("AppleX_gram")
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_new("c", [cfg], 1.0)
        bugs = self.dir / "bugs"
        bugs.mkdir()
        (bugs / "registry.json").write_text(json.dumps({"version": 1, "bugs": {
            "k1": {"id": "BUG-0007", "bug_key": "k1", "crashes": [
                {"report": "a.panic", "first_seen": "2026-10-01T00:00:00+00:00", "signature": "S1",
                 "campaign": "earlier", "item": None, "origin": "fuzz"},
                {"report": "b.panic", "first_seen": "2026-10-23T00:00:00+00:00", "signature": "S1",
                 "campaign": "c", "item": "AppleX_gram-1", "origin": "fuzz"}]},
            "k2": {"id": "BUG-0009", "bug_key": "k2", "crashes": [
                {"report": "d.panic", "first_seen": "2026-10-23T01:00:00+00:00", "signature": "S2",
                 "campaign": "c", "item": "AppleX_gram-1", "origin": "fuzz"}]}}}))
        s = fc.load_state("c")
        s["incidents"] = [{"kind": "crash", "item": "AppleX_gram-1", "signature": "S1",
                           "bug_ids": ["BUG-0007"], "crashing_kext": "AppleX", "decision": "suspect",
                           "title": "panic: x"}]
        with mock.patch.object(fc, "BUGS_DIR", bugs):
            fc.record_bug_line(s)
            found = fc.campaign_bugs("c")
            fc.write_readme("c", s=dict(s, items={"AppleX_gram-1": {"status": "running"}},
                                         item_order=["AppleX_gram-1"]))
        line = (self.dir / "campaigns" / "c" / "bugs.log").read_text()
        self.assertIn("AppleX_gram-1", line)
        self.assertIn("sig S1  BUG-0007  (first seen in earlier)  in AppleX  -> suspect  panic: x", line)
        self.assertEqual(found["BUG-0007"]["first_here"], False)
        self.assertEqual(found["BUG-0009"]["first_here"], True)
        text = (self.dir / "campaigns" / "c" / "README.md").read_text()
        self.assertIn("`BUG-0007` -- 1 sighting(s) in AppleX_gram-1; first seen in earlier", text)
        self.assertIn("`BUG-0009` -- 1 sighting(s) in AppleX_gram-1; first seen here", text)


class PlanLayoutTest(unittest.TestCase):
    """A plan-layout campaign: the manager runs on a rendered effective config
    under campaigns/<name>/<config-id>/<item-id>/, and everything an item
    produces lives there."""

    BOX = {"target": "darwin/arm64", "syzkaller": "/tree", "http": "127.0.0.1:1", "procs": 1,
           "type": "none", "sandbox": "none", "reproduce": False,
           "kext_coverage": {"kcov_device": "/dev/pishi"}}

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "config").mkdir()
        (self.root / "campaigns").mkdir()
        (self.root / "config" / "box.json").write_text(json.dumps(self.BOX))
        self.cfg = self.root / "config" / "AppleSMC_gram.cfg"
        self.cfg.write_text("# the authored exclusion must survive rendering\n" + json.dumps({
            "workdir": "/should/be/ignored", "procs": 1,
            "kext_coverage": {"kext_id": 2, "cover_log": "x.log"},
            "enable_syscalls": ["syz_IOServiceOpen$AppleSMC_C", "syz_IOConnectCallMethod$C_0",
                                "syz_IOConnectCallMethod$C_1"],
            "disable_syscalls": ["syz_IOConnectCallMethod$C_1"], "executor_name": "smc"}))
        self._patches = [mock.patch.object(fc, "REPO_ROOT", self.root),
                         mock.patch.object(fc, "CAMPAIGN_DIR", self.root / "campaigns"),
                         mock.patch.object(fc, "STATE_DIR", self.root / "state"),
                         mock.patch.object(fc, "RUN_DIR", self.root / "run"),
                         mock.patch.object(fc, "BOX_PATH", self.root / "config" / "box.json"),
                         mock.patch.object(fc, "log", lambda m: None)]
        for p in self._patches:
            p.start()
        (self.root / "state").mkdir()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        self._tmp.cleanup()

    def _def(self):
        return dict(fc.DEFAULTS, layout="plan", name="camp",
                    items=[{"id": "AppleSMC_gram-1", "config": str(self.cfg), "max_hours": 1},
                           {"id": "AppleSMC_gram-2", "config": str(self.cfg), "max_hours": 1}])

    def _item(self, n=1):
        return {"id": "AppleSMC_gram-%d" % n, "config": str(self.cfg)}

    def test_the_manager_runs_on_the_rendered_effective_config(self):
        s = fc.init_state("camp")
        started = []

        def fake_ensure(st, cfg, dd=None):
            started.append(cfg)
            st["status"] = "halted"
            raise RuntimeError("stop here")
        with mock.patch.object(fc, "load_def", lambda n: self._def()), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "breaker", lambda *a: None), \
             mock.patch.object(fc, "reconcile_boot", lambda *a: None), \
             mock.patch.object(fc, "reconcile_gap", lambda *a, **k: None), \
             mock.patch.object(fc, "results_commit", lambda *a, **k: None), \
             mock.patch.object(fc, "ensure_running", fake_ensure):
            fc.cmd_run("camp")
        idir = self.root / "campaigns" / "camp" / "AppleSMC_gram" / "AppleSMC_gram-1"
        self.assertEqual(started, [str(idir / "camp.AppleSMC_gram-1.cfg")])
        eff = json.loads((idir / "camp.AppleSMC_gram-1.cfg").read_text())
        self.assertEqual(eff["workdir"], str(idir / "workdir"))          # runtime: rendered per item
        self.assertEqual(eff["kext_coverage"], {"kcov_device": "/dev/pishi", "kext_id": 2,
                                                "cover_log": "cover.log"})
        self.assertEqual(eff["procs"], 1)                                 # box key
        self.assertEqual(eff["disable_syscalls"], ["syz_IOConnectCallMethod$C_1"])   # authored kept
        meta = json.loads((idir / "item.json").read_text())
        self.assertEqual((meta["campaign"], meta["item"], meta["config"]),
                         ("camp", "AppleSMC_gram-1", str(self.cfg)))
        self.assertEqual(s["current_item"], "AppleSMC_gram-1")
        # the per-item keys everything else hangs off
        s["current_config"] = started[0]
        self.assertEqual(fc.qstate_path(started[0]), idir / "quarantine.json")
        self.assertEqual(fc.authored_config(s), str(self.cfg))
        self.assertEqual(fc.target_of(s)["kext"], "AppleSMC")        # from the config's name
        self.assertEqual(fc.evidence_root(s), idir)
        self.assertEqual(fc.config_id(started[0]), "camp.AppleSMC_gram-1")   # the session id

    def test_the_quarantine_is_unioned_into_the_authored_exclusions(self):
        eff, _ = fc.render_item("camp", self._item())
        qs = fc.qm.init_state()
        fc.qm._add_hard(qs, ["syz_IOConnectCallMethod$C_0"])
        self.assertTrue(fc.apply_disabled(eff, qs))
        self.assertEqual(json.loads(Path(eff).read_text())["disable_syscalls"],
                         ["syz_IOConnectCallMethod$C_0", "syz_IOConnectCallMethod$C_1"])
        self.assertFalse(fc.apply_disabled(eff, qs))                  # nothing changed

    def test_a_known_culprit_is_benched_at_first_sighting_when_opted_in(self):
        eff, _ = fc.render_item("camp", self._item())
        s = fc.init_state("camp")
        s.update(current_config=str(eff), current_item="AppleSMC_gram-1",
                 incidents=[{"kind": "crash", "config": str(eff)}])
        d = dict(self._def(), defaults={"reuse_known_culprits": True})
        with mock.patch.object(fc, "route_bug_registry", lambda *a, **k: ["BUG-0001"]), \
             mock.patch.object(fc, "latest_panic_signature", lambda st: "S1"), \
             mock.patch.object(fc, "known_culprit", lambda sig: {"bug_id": "BUG-0001", "job": "j",
                                                                 "selectors": ["syz_IOConnectCallMethod$C_0"]}):
            self.assertFalse(fc.handle_crash(s, d, {"panics": ["/p.panic"]}))
        self.assertEqual(s["incidents"][-1]["decision"], "benched (known BUG-0001)")
        self.assertIn("syz_IOConnectCallMethod$C_0", json.loads(Path(eff).read_text())["disable_syscalls"])
        q = json.loads((Path(eff).parent / "quarantine.json").read_text())
        self.assertEqual(q["catalog"]["S1"]["known_from"], "BUG-0001")
        # off by default: the same crash goes through the SUSPECT gate instead
        s2 = fc.init_state("camp")
        s2.update(current_config=str(eff), current_item="AppleSMC_gram-1",
                  incidents=[{"kind": "crash", "config": str(eff)}])
        with mock.patch.object(fc, "route_bug_registry", lambda *a, **k: []), \
             mock.patch.object(fc, "latest_panic_signature", lambda st: "S2"), \
             mock.patch.object(fc, "known_culprit", lambda sig: {"bug_id": "B", "selectors": ["x"]}):
            fc.handle_crash(s2, self._def(), {"panics": []})
        self.assertEqual(s2["incidents"][-1]["decision"], "suspect")

    def test_triage_jobs_live_under_the_item_and_are_addressed_by_path(self):
        eff, _ = fc.render_item("camp", self._item())
        s = fc.init_state("camp")
        s.update(current_config=str(eff), current_item="AppleSMC_gram-1", session_id="camp.AppleSMC_gram-1")
        ring = Path(eff).parent / "workdir" / "ring_buffer"
        ring.mkdir(parents=True)
        calls = []
        with mock.patch.object(fc, "triage", lambda *a, **k: calls.append(a) or (0, "")):
            self.assertTrue(fc.begin_triage(s, self._def(), "S1", ring=ring))
        args = calls[0]
        jdir = Path(eff).parent / "triage" / "t1"
        self.assertEqual(args[:2], ("new", "t1"))
        self.assertEqual(args[args.index("--dir") + 1], str(jdir))
        self.assertEqual(args[args.index("--config") + 1], "AppleSMC_gram")
        self.assertEqual(args[args.index("--fuzzed-kext") + 1], "AppleSMC")
        self.assertEqual(args[args.index("--kcov-device") + 1], "/dev/pishi")   # from box.json
        self.assertEqual(s["triage_job"], str(jdir))
        jdir.mkdir(parents=True)
        (jdir / "job.json").write_text(json.dumps({"stage": "MERGE"}))
        self.assertEqual(fc.triage_state(s["triage_job"])["stage"], "MERGE")
        self.assertEqual(fc.job_label(s["triage_job"]), "t1")

    def test_results_are_committed_per_item(self):
        eff, _ = fc.render_item("camp", self._item())
        s = fc.init_state("camp")
        s["current_config"] = str(eff)
        d = dict(self._def(), results_repo="/r")
        cmds = []
        with mock.patch.object(fc.subprocess, "run", lambda cmd, **k: cmds.append(cmd) or mock.Mock(returncode=0)):
            fc.results_commit(s, d, "start")
        cmd = cmds[0]
        self.assertEqual(cmd[cmd.index("--unit") + 1], "camp/AppleSMC_gram/AppleSMC_gram-1")
        self.assertEqual(cmd[cmd.index("--kext") + 1], "AppleSMC")
        self.assertEqual(cmd[cmd.index("--tag-prefix") + 1], "camp/AppleSMC_gram-1")

    def test_a_legacy_campaign_does_not_run(self):
        s = fc.init_state("camp")
        started = []
        with mock.patch.object(fc, "load_def", lambda n: dict(fc.DEFAULTS, layout="legacy", name="camp",
                                                                 items=[{"config": str(self.cfg), "max_hours": 1 / 3600}])), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "ensure_running", lambda *a, **k: started.append(a)):
            fc.cmd_run("camp")
        self.assertEqual(started, [])


class DeviceHeldTest(unittest.TestCase):
    """An executor that outlives its session holds /dev/pishi, and no manager can
    start until the box reboots. The driver looks before it starts or resumes an
    item -- before the item's clock is stamped -- and reboots rather than halting.

    Both halts of set1_hooks_30m (12/11) were this: a program wedged during
    fuzzing, then an executor left behind when an item ended, which cost the
    next item its whole budget."""

    class _Rebooted(Exception):
        pass

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _rows(self, *lines):
        """ps rows as _ps_rows returns them: (pid, stat, command)."""
        return [(int(l.split(None, 2)[0]), l.split(None, 2)[1], l.split(None, 2)[2]) for l in lines]

    BUILT = str(fc.REPO_ROOT / "bin/darwin_arm64/syz-executor")

    def _held(self, looks, kill=None, grace=3):
        """The real check against a scripted sequence of ps tables (the last one
        repeats). Returns (result, pids sent SIGKILL)."""
        killed = []

        def do_kill(pid, sig):
            if kill:
                kill(pid)
            killed.append(pid)

        seq = list(looks)
        with mock.patch.object(fc, "_ps_rows", lambda: seq.pop(0) if len(seq) > 1 else seq[0]), \
             mock.patch.object(fc.os, "kill", do_kill), \
             mock.patch.object(fc.time, "sleep", lambda n: None), \
             mock.patch.object(fc, "log", lambda m: None):
            return _REAL_EXECUTORS_HOLDING_DEVICE(grace=grace), killed

    def test_only_this_trees_executors_are_found(self):
        rows = self._rows("527 U %s exec" % self.BUILT,
                          "528 S /tmp/syz-exec-camp.item-1-0/bluetoothd exec",      # renamed staged copy
                          "529 S /Users/wan/fuzz-eval/syz/bin/darwin_arm64/syz-executor runner 0",
                          "530 S %s/bin/syz-manager -config x.cfg" % fc.REPO_ROOT,
                          "531 S /bin/zsh -c tail -f syz-executor.log")
        self.assertEqual([(p, st) for p, st, _ in fc.our_executors(rows)],
                         [(527, "U"), (528, "S")])

    def test_a_leftover_is_killed_first_and_a_killed_one_is_no_reason_to_reboot(self):
        """A stop does not always reap a program's own `exec` child. It is an
        ordinary process: SIGKILL removes it, and the box must not reboot for it."""
        alive = self._rows("527 S %s exec" % self.BUILT)
        held, killed = self._held([alive, []])
        self.assertEqual((held, killed), ([], [527]))

    def test_an_executor_that_survives_the_kill_and_the_grace_holds_the_device(self):
        alive = self._rows("527 S %s exec" % self.BUILT)
        held, killed = self._held([alive])
        self.assertEqual(([p for p, _, _ in held], killed), ([527], [527]))

    def test_a_wedged_executor_is_not_signalled_but_gets_the_whole_grace(self):
        wedged = self._rows("527 U %s exec" % self.BUILT)
        held, killed = self._held([wedged])
        self.assertEqual(([p for p, _, _ in held], killed), ([527], []))
        held, _ = self._held([wedged, wedged, []])               # exits on the third look
        self.assertEqual(held, [])

    def test_a_running_manager_or_tool_owns_its_executors(self):
        """Their executors are not leftovers -- including a syz-gramcov run from
        this tree, which the box must never reboot under."""
        ex = "527 S %s runner 0" % self.BUILT
        for owner in ("%s/bin/syz-manager -config x.cfg" % fc.REPO_ROOT,
                      "%s/bin/darwin_arm64/syz-gramcov -config x.cfg" % fc.REPO_ROOT,
                      "/elsewhere/syz-execprog prog.syz"):
            held, killed = self._held([self._rows(ex, "9 S %s" % owner)])
            self.assertEqual((held, killed), ([], []), owner)

    def test_a_ps_that_fails_is_never_a_reason_to_reboot(self):
        """Fail closed: not seeing the manager must not read as 'no manager'."""
        self.assertEqual(self._held([None]), ([], []))
        # ... also when it fails during the grace, with a live executor seen before
        held, _ = self._held([self._rows("527 U %s exec" % self.BUILT), None])
        self.assertEqual(held, [])

    def test_another_users_executor_is_left_alone(self):
        def eperm(pid):
            raise PermissionError("not yours")
        held, _ = self._held([self._rows("527 S %s exec" % self.BUILT)], kill=eperm)
        self.assertEqual(held, [])

    def _run(self, reboot, setup=None, **limits):
        """cmd_run on a one-item campaign whose device is held; `reboot` stands in
        for request_reboot. Returns (state, calls in order)."""
        s = fc.init_state("camp")
        if setup:
            setup(s)
        d = dict(fc.DEFAULTS, name="camp", items=[{"config": "/a.cfg", "max_hours": 1}], **limits)
        calls = []

        def session(*args, **kw):
            calls.append("session %s" % args[0])
            return 0, ""

        def do_reboot():
            calls.append("reboot")
            return reboot()

        def started(*a, **k):
            calls.append("ensure_running")
            raise RuntimeError("stop here")      # ends cmd_run instead of supervising

        def advance(*a, **k):
            calls.append("advance_triage")
            raise self._Rebooted()               # ends cmd_run instead of triaging

        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "RUN_DIR", self.dir), \
             mock.patch.object(fc, "load_def", lambda n: d), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "breaker", lambda *a: None), \
             mock.patch.object(fc, "reconcile_boot", lambda *a: None), \
             mock.patch.object(fc, "reconcile_gap", lambda *a, **k: None), \
             mock.patch.object(fc, "results_commit", lambda *a, **k: None), \
             mock.patch.object(fc, "log", lambda m: None), \
             mock.patch.object(fc, "session", session), \
             mock.patch.object(fc, "request_reboot", do_reboot), \
             mock.patch.object(fc, "take_requests",
                               lambda st: calls.append("take_requests") or []), \
             mock.patch.object(fc, "executors_holding_device",
                               lambda grace=0: [(527, "U", "syz-executor exec")]), \
             mock.patch.object(fc, "ensure_running", started), \
             mock.patch.object(fc, "reconcile_triage_gap", lambda *a, **k: None), \
             mock.patch.object(fc, "advance_triage", advance):
            try:
                fc.cmd_run("camp")
            except self._Rebooted:
                calls.append("box went down")
        return s, calls

    def test_a_held_device_reboots_the_box_before_the_item_starts(self):
        def reboot():
            raise self._Rebooted()
        s, calls = self._run(reboot)
        # the stack is captured first (it is gone after the reboot), no manager is started
        # ... and the operator's requests are not read: the reboot would lose them
        self.assertEqual(calls, ["session diagnose-hang", "reboot", "box went down"])
        self.assertEqual(s["status"], "running")                 # not halted: it resumes after the boot
        item = next(iter(s["items"].values()))
        self.assertEqual(item["status"], "pending")              # the item was not started ...
        self.assertFalse(s.get("config_started_at"))             # ... nor its clock
        self.assertEqual(s["device_reboots"], 1)
        # no item was running: the relaunch must not bill this reboot to the next one
        self.assertIs(s.get("uncharged_reboot"), True)

    @staticmethod
    def _triaging(boots):
        def setup(s):
            s.update(status="running", phase="triaging", triage_job="camp_t1",
                     triage_bug_sig="hang:abc", triage_hang=True, triage_boots=boots)
            s["items"] = {}
        return setup

    def test_a_held_device_reboots_before_a_new_triage_job_runs(self):
        """The hang a hang triage was started for still holds the device: its
        first probe would time out, and in a hang search that is a positive."""
        def reboot():
            raise self._Rebooted()
        s, calls = self._run(reboot, setup=self._triaging(0))
        self.assertEqual(calls, ["session diagnose-hang", "reboot", "box went down"])

    def test_a_running_triage_job_reboots_for_itself(self):
        s, calls = self._run(lambda: self.fail("rebooted for a job's own hang"),
                             setup=self._triaging(2))
        self.assertNotIn("reboot", calls)
        self.assertIn("advance_triage", calls)

    def test_the_relaunch_charges_that_reboot_to_no_item(self):
        s = fc.init_state("camp")
        s["status"], s["phase"], s["uncharged_reboot"] = "running", "fuzzing", True
        d = dict(fc.DEFAULTS, name="camp", items=[{"config": "/a.cfg", "max_hours": 1}])
        charged = []
        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "RUN_DIR", self.dir), \
             mock.patch.object(fc, "load_def", lambda n: d), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "breaker", lambda *a: "stop here"), \
             mock.patch.object(fc, "reconcile_boot", lambda *a: None), \
             mock.patch.object(fc, "reconcile_gap", lambda *a, **k: charged.append(1)), \
             mock.patch.object(fc, "log", lambda m: None):
            fc.cmd_run("camp")
        self.assertEqual(charged, [])
        self.assertNotIn("uncharged_reboot", s)                  # once only

    def test_a_campaign_can_turn_the_reboot_off(self):
        """limits.reboot_on_held_device: false -- for a campaign run by hand on a
        machine someone is working on. The device is not even looked at; a held
        one then fails the start as it used to."""
        s, calls = self._run(lambda: self.fail("must not reboot"), reboot_on_held_device=False)
        self.assertNotIn("reboot", calls)
        self.assertIn("ensure_running", calls)

    def test_a_held_device_the_box_cannot_reboot_from_halts_and_says_how_to_fix_it(self):
        s, calls = self._run(lambda: "sudo: a password is required")
        self.assertEqual(calls, ["session diagnose-hang", "reboot"])
        self.assertEqual(s["status"], "halted")
        self.assertEqual(fc.halt_kind(s["halt_reason"]), "device")
        self.assertIn("password is required", s["halt_reason"])
        self.assertIn("resume camp", s["halt_reason"])
        self.assertIn("NOPASSWD: /sbin/shutdown -r now", s["halt_reason"])
        self.assertEqual(next(iter(s["items"].values()))["status"], "pending")
        # a device problem is the box's: the box runner stops rather than start the next campaign
        self.assertEqual(fc.box_next_move("halted", s["halt_reason"])[0], "stop")


class PortBusyTest(unittest.TestCase):
    """The manager's http port can stay busy after a stop for longer than the
    retries wait. On 03/12/2026 the bind was refused, with nothing listening,
    for over 11 minutes after a hang (macOS keeps a connection whose peer went
    away up to keepcnt 8 x keepintvl 75 s); the campaign halted and the box sat
    idle for 18 h. The driver now waits longer, then reboots -- but only for a
    port nothing listens on, or one our own manager holds."""

    HTTP = "127.0.0.1:56758"

    class _Rebooted(Exception):
        pass

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    # --- ensure_running ----------------------------------------------------------
    def _ensure(self, s, cfg, rcs, info=None):
        """ensure_running on a stopped session whose fuzz-session calls return
        `rcs` in turn (the last repeats). Returns (calls, sleeps, raised)."""
        info = info or {"found": True, "status": "stopped", "http": "127.0.0.1:1"}
        seq, calls, sleeps = list(rcs), [], []

        def session(*args, **kw):
            calls.append(args[0])
            return (seq.pop(0) if len(seq) > 1 else seq[0]), ""

        with mock.patch.object(fc, "inspect", lambda sid: info), \
             mock.patch.object(fc, "apply_known_hangs", lambda *a: []), \
             mock.patch.object(fc, "apply_disabled", lambda *a: None), \
             mock.patch.object(fc, "load_qstate", lambda c: {}), \
             mock.patch.object(fc, "results_commit", lambda *a, **k: None), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "log", lambda m: None), \
             mock.patch.object(fc.time, "sleep", sleeps.append), \
             mock.patch.object(fc, "session", session):
            try:
                fc.ensure_running(s, str(cfg), dict(fc.DEFAULTS))
            except RuntimeError as e:
                return calls, sleeps, e
        return calls, sleeps, None

    def test_a_port_busy_through_every_retry_raises_port_busy(self):
        cfg = self.dir / "x.cfg"
        cfg.write_text('# a comment, as cfgutil allows\n{"http": "%s", "workdir": "w"}\n' % self.HTTP)
        calls, sleeps, e = self._ensure(fc.init_state("camp"), cfg, [fc.SESSION_EXIT_PORT_BUSY])
        self.assertIsInstance(e, fc.PortBusy)
        self.assertIsInstance(e, RuntimeError)                  # a caller that does not look still halts
        self.assertTrue(str(e).startswith("could not start session for %s" % cfg), str(e))
        self.assertEqual((e.cfg, e.http), (str(cfg), self.HTTP))   # the config's, not the record's
        # one try and every retry, all resumes: a busy port is no reason for a fresh start
        self.assertEqual(calls, ["resume"] * (1 + fc.PORT_BUSY_RETRIES))
        self.assertEqual(sleeps, [fc.PORT_BUSY_RETRY_SECONDS] * fc.PORT_BUSY_RETRIES)
        self.assertEqual(fc.halt_kind(str(e)), "port")

    def test_the_wait_outlasts_an_orphaned_connection(self):
        """fuzz-session waits up to 120 s itself on each try; together with the
        retries that must comfortably exceed macOS's 600 s keepalive."""
        window = 120 * (1 + fc.PORT_BUSY_RETRIES) + fc.PORT_BUSY_RETRY_SECONDS * fc.PORT_BUSY_RETRIES
        self.assertGreaterEqual(window, 15 * 60)

    def test_an_unreadable_config_takes_the_http_of_the_record(self):
        _, _, e = self._ensure(fc.init_state("camp"), self.dir / "gone.cfg",
                               [fc.SESSION_EXIT_PORT_BUSY],
                               info={"found": True, "status": "stopped", "http": self.HTTP})
        self.assertEqual(e.http, self.HTTP)

    def test_another_failure_is_still_a_plain_runtime_error(self):
        calls, _, e = self._ensure(fc.init_state("camp"), self.dir / "x.cfg", [1])
        self.assertNotIsInstance(e, fc.PortBusy)
        self.assertEqual(str(e), "could not start session for %s" % (self.dir / "x.cfg"))
        self.assertEqual(calls, ["resume", "start"])

    def test_a_started_session_ends_the_reboot_streak(self):
        s = fc.init_state("camp")
        s["port_reboots_streak"] = 1
        calls, _, e = self._ensure(s, self.dir / "x.cfg", [fc.SESSION_EXIT_PORT_BUSY, 0])
        self.assertIsNone(e)
        self.assertEqual(calls, ["resume", "resume"])
        self.assertEqual(s["port_reboots_streak"], 0)

    def test_a_resume_by_the_operator_ends_the_reboot_streak(self):
        s = fc.init_state("camp")
        s.update(status="halted", port_reboots_streak=2)
        with mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "log", lambda m: None):
            fc._set_status("camp", "running")
        self.assertEqual(s["port_reboots_streak"], 0)

    # --- who holds the port --------------------------------------------------------
    def _holder(self, pids, args=None, refuses=True, cfg="/w/a.cfg"):
        with mock.patch.object(fc, "_listen_pids", lambda port: pids), \
             mock.patch.object(fc, "_proc_args", lambda pid: (args or {}).get(pid, "")), \
             mock.patch.object(fc, "_port_refuses", lambda host, port: refuses):
            return fc.port_holder(self.HTTP, cfg)

    def test_a_port_nothing_listens_on_may_be_freed_by_a_reboot(self):
        ok, why = self._holder([])
        self.assertTrue(ok)
        self.assertIn("nothing listens", why)

    def test_a_listener_lsof_cannot_see_is_not_ours(self):
        """lsof shows only this user's processes: one that accepts a connect
        is someone else's listener, not a closing connection."""
        ok, why = self._holder([], refuses=False)
        self.assertFalse(ok)

    def test_our_own_manager_may_be_rebooted_away(self):
        cfg = self.dir / "a.cfg"
        cfg.write_text("{}")
        ok, why = self._holder([4242], {4242: "/r/bin/darwin_arm64/syz-manager -config %s/./a.cfg -bench b"
                                        % self.dir}, cfg=str(cfg))
        self.assertTrue(ok, why)
        self.assertIn("4242", why)

    def test_any_other_listener_is_left_alone(self):
        for args in ("/usr/bin/python3 -m http.server 56758",
                     "/r/bin/darwin_arm64/syz-manager -config /w/other.cfg",
                     ""):
            ok, why = self._holder([4242], {4242: args})
            self.assertFalse(ok, args)
            self.assertIn("pid 4242", why)
            self.assertIn(args or "(gone?)", why)
        # one foreign listener among our managers is enough
        ok, _ = self._holder([1, 2], {1: "syz-manager -config /w/a.cfg", 2: "nc -l 56758"})
        self.assertFalse(ok)

    def test_a_holder_that_cannot_be_told_is_never_a_reason_to_reboot(self):
        self.assertFalse(self._holder(None)[0])                   # lsof failed
        self.assertFalse(fc.port_holder("", "/w/a.cfg")[0])       # no port in the config

    def test_the_evidence_is_what_lsof_and_netstat_print(self):
        ran = []

        def run(cmd, stdout=None, **kw):
            ran.append(cmd[0])
            stdout.write("output of %s\n" % cmd[0])
            return mock.Mock(returncode=0)
        out = self.dir / "hangs" / "t"
        with mock.patch.object(fc.subprocess, "run", run), \
             mock.patch.object(fc, "log", lambda m: None):
            fc.save_port_evidence(self.HTTP, out)
        self.assertEqual(ran, ["/usr/sbin/lsof", "/usr/sbin/netstat"])
        self.assertIn("-iTCP:56758", (out / "lsof.txt").read_text())
        self.assertIn("output of /usr/sbin/netstat", (out / "netstat.txt").read_text())

    # --- cmd_run -------------------------------------------------------------------
    def _run(self, reboot, holder=(True, "nothing listens on port 56758"), setup=None, **limits):
        """cmd_run on a one-item campaign whose manager cannot start because the
        port stays busy; `reboot` stands in for request_reboot and `holder` for
        port_holder. Returns (state, calls in order)."""
        s = fc.init_state("camp")
        if setup:
            setup(s)
        d = dict(fc.DEFAULTS, name="camp", items=[{"config": "/a.cfg", "max_hours": 1}], **limits)
        calls = []

        def started(*a, **k):
            calls.append("ensure_running")
            raise fc.PortBusy("/a.cfg", self.HTTP)

        def do_reboot():
            calls.append("reboot")
            return reboot()

        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "RUN_DIR", self.dir), \
             mock.patch.object(fc, "load_def", lambda n: d), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "breaker", lambda *a: None), \
             mock.patch.object(fc, "reconcile_boot", lambda *a: None), \
             mock.patch.object(fc, "reconcile_gap", lambda *a, **k: None), \
             mock.patch.object(fc, "results_commit", lambda *a, **k: None), \
             mock.patch.object(fc, "log", lambda m: None), \
             mock.patch.object(fc, "take_requests", lambda st: []), \
             mock.patch.object(fc, "ensure_running", started), \
             mock.patch.object(fc, "port_holder",
                               lambda http, cfg: calls.append("port_holder %s %s" % (http, cfg))
                               or holder), \
             mock.patch.object(fc, "save_port_evidence",
                               lambda http, out: calls.append(("evidence", http, out))), \
             mock.patch.object(fc, "request_reboot", do_reboot):
            try:
                fc.cmd_run("camp")
            except self._Rebooted:
                calls.append("box went down")
        return s, calls

    def _reboots(self):
        raise self._Rebooted()

    def test_a_port_nothing_listens_on_reboots_the_box(self):
        def setup(s):
            s["run_prep_started"] = time.time() - 1200       # the retries' 20 minutes
        s, calls = self._run(self._reboots, setup=setup)
        self.assertEqual(calls[:2], ["ensure_running", "port_holder %s /a.cfg" % self.HTTP])
        evidence = calls[2]
        self.assertEqual(evidence[:2], ("evidence", self.HTTP))
        self.assertEqual(evidence[2].parent, self.dir / "hangs")   # where device reboots keep theirs
        self.assertEqual(calls[3:], ["reboot", "box went down"])
        self.assertEqual(s["status"], "running")                 # not halted: it resumes after the boot
        self.assertEqual((s["port_reboots"], s["port_reboots_streak"]), (1, 1))
        self.assertEqual(s["activity"], "rebooting")
        self.assertEqual(next(iter(s["items"].values()))["status"], "running")
        # the retries are banked as preparation, not left for the relaunch to
        # charge to the reboot
        self.assertIsNone(s["run_prep_started"])
        self.assertAlmostEqual(s["prep_seconds"], 1200, delta=5)
        self.assertEqual(s["active_seconds"], 0.0)

    def test_a_second_reboot_in_a_row_is_allowed_a_third_is_not(self):
        s, calls = self._run(self._reboots, setup=lambda s: s.update(port_reboots_streak=1))
        self.assertIn("reboot", calls)
        self.assertEqual(s["port_reboots_streak"], 2)
        s, calls = self._run(lambda: self.fail("must not reboot"),
                             setup=lambda s: s.update(port_reboots_streak=2))
        self.assertNotIn("reboot", calls)
        self.assertEqual(s["status"], "halted")
        self.assertTrue(s["halt_reason"].startswith("could not start session for /a.cfg"))
        self.assertIn("2 reboot(s) in a row", s["halt_reason"])
        self.assertEqual(fc.halt_kind(s["halt_reason"]), "port")

    def test_a_port_another_program_listens_on_halts(self):
        why = "pid 4242 listens on port 56758: python3 triage.py run x"
        s, calls = self._run(lambda: self.fail("must not reboot"), holder=(False, why))
        self.assertNotIn("reboot", calls)
        self.assertFalse([c for c in calls if isinstance(c, tuple)])  # no evidence either
        self.assertEqual(s["status"], "halted")
        self.assertTrue(s["halt_reason"].startswith("could not start session for /a.cfg"))
        self.assertIn(why, s["halt_reason"])
        # the quoted command names triage, but this is the box's problem: the box stops
        self.assertEqual(fc.halt_kind(s["halt_reason"]), "port")
        self.assertEqual(fc.box_next_move("halted", s["halt_reason"])[0], "stop")

    def test_a_campaign_can_turn_the_reboot_off(self):
        s, calls = self._run(lambda: self.fail("must not reboot"), reboot_on_busy_port=False)
        self.assertEqual(calls, ["ensure_running"])              # the holder is not even looked at
        self.assertEqual(s["status"], "halted")
        self.assertEqual(s["halt_reason"], str(fc.PortBusy("/a.cfg", self.HTTP)))

    def test_a_busy_port_the_box_cannot_reboot_from_halts_and_says_how_to_fix_it(self):
        s, calls = self._run(lambda: "sudo: a password is required")
        self.assertEqual(calls[-1], "reboot")
        self.assertEqual(s["status"], "halted")
        self.assertTrue(s["halt_reason"].startswith("could not start session for /a.cfg"))
        self.assertIn("password is required", s["halt_reason"])
        self.assertIn("resume camp", s["halt_reason"])
        self.assertIn("NOPASSWD: /sbin/shutdown -r now", s["halt_reason"])
        self.assertEqual(fc.halt_kind(s["halt_reason"]), "port")
        self.assertEqual(fc.box_next_move("halted", s["halt_reason"])[0], "stop")


class BootFailureTest(unittest.TestCase):
    """The PMU counts failed boots across resets; enough in a row and the Mac
    comes up in recoveryOS (Panic Medic), where nothing restarts the campaign.
    macOS clears the count ten seconds into a boot. The driver waits for that
    before touching the device, halts when boots are failing in a row, and
    keeps the history macOS itself does not."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.logs = []
        self._patches = [mock.patch.object(fc, "RUN_DIR", self.dir),
                         mock.patch.object(fc, "log", self.logs.append),
                         mock.patch.object(fc, "boot_epoch", lambda: 1000.0),
                         mock.patch.object(fc, "newest_panic_report", lambda: "panic-x.panic"),
                         mock.patch.object(fc.bootinfo, "nvram_boot_vars",
                                           lambda: {"ignition-failure-boot": "local"}),
                         mock.patch.object(fc.time, "sleep", lambda n: None)]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        self._tmp.cleanup()

    def _settle(self, readings, **limits):
        """settle_after_boot against a scripted sequence of counter readings."""
        seq = list(readings)
        with mock.patch.object(fc.bootinfo, "pmu_boot_counters",
                               lambda: seq.pop(0) if len(seq) > 1 else seq[0]):
            return _REAL_SETTLE_AFTER_BOOT("camp", dict(fc.DEFAULTS, **limits))

    def _history(self):
        return [json.loads(l) for l in fc.boot_history_path().read_text().splitlines()]

    ZERO = {"panic": 0, "fail": 0, "stage": 0}
    ONE = {"panic": 1, "fail": 1, "stage": 0}
    TWO = {"panic": 2, "fail": 2, "stage": 0}

    def test_a_clean_boot_starts_at_once_and_is_recorded(self):
        self.assertIsNone(self._settle([self.ZERO]))
        h = self._history()
        self.assertEqual(len(h), 1)
        self.assertEqual((h[0]["counters_first"], h[0]["waited"], h[0]["campaign"]),
                         (self.ZERO, 0, "camp"))
        self.assertEqual(h[0]["nvram"], {"ignition-failure-boot": "local"})
        self.assertEqual(h[0]["newest_panic"], "panic-x.panic")

    def test_it_waits_for_macos_to_clear_the_count_before_fuzzing(self):
        """One failed boot is every panic-reboot: wait for the clear, then go."""
        self.assertIsNone(self._settle([self.ONE, self.ONE, self.ZERO]))
        h = self._history()[0]
        self.assertEqual((h["counters_first"], h["counters_settled"], h["waited"]),
                         (self.ONE, self.ZERO, 4))

    def test_boots_failing_in_a_row_halt_the_campaign(self):
        reason = self._settle([self.TWO, self.ZERO])
        self.assertIn("2 failed boots in a row", reason)
        self.assertIn("resume camp", reason)
        self.assertEqual(fc.halt_kind(reason), "boot")
        # it is the box's problem: the box runner stops, it does not start the next campaign
        self.assertEqual(fc.box_next_move("halted", reason)[0], "stop")
        self.assertEqual(self._history()[0]["counters_first"], self.TWO)

    def test_the_halt_can_be_turned_off_and_the_limit_raised(self):
        self.assertIsNone(self._settle([self.TWO, self.ZERO], boot_fail_limit=0))
        self.assertIsNone(self._settle([self.TWO, self.ZERO], boot_fail_limit=3))

    def test_a_count_that_never_clears_does_not_wait_forever(self):
        self.assertIsNone(self._settle([self.ONE], boot_settle_seconds=6))
        self.assertEqual(self._history()[0]["waited"], 6)
        self.assertTrue(any("still reads 1 failed boot" in m for m in self.logs))

    def test_unreadable_counters_are_no_reason_to_wait_or_halt(self):
        """Other hardware, or ioreg failed: nothing to guard on, the boot is still recorded."""
        self.assertIsNone(self._settle([None]))
        self.assertIsNone(self._history()[0]["counters_first"])

    def test_one_boot_is_recorded_once_and_the_gap_to_the_previous_one_is_kept(self):
        self._settle([self.ZERO])
        self._settle([self.ZERO])                                 # a second campaign, same boot
        self.assertEqual(len(self._history()), 1)
        with mock.patch.object(fc, "boot_epoch", lambda: 1090.0): # the next boot, 90s later
            self._settle([self.ONE, self.ZERO])
        h = self._history()
        self.assertEqual(len(h), 2)
        self.assertEqual(h[1]["since_previous_boot"], 90)

    def test_a_history_that_cannot_be_written_does_not_stop_the_campaign(self):
        with mock.patch.object(fc, "boot_history_path", lambda: self.dir / "no" / "\0bad"):
            self.assertIsNone(self._settle([self.ZERO]))


class BoxBusyPrecision(unittest.TestCase):
    """box_busy must match the program EXECUTED, not any mention of its name.

    running_processes() substring-matches the whole command line, so a shell whose
    argv merely contains "syz-manager" reads as a live campaign -- which is exactly
    what a doctor run in a terminal looks like.
    """

    def _busy(self, table):
        with mock.patch.object(fc, "running_processes", return_value=table):
            return fc.box_busy()

    def test_a_shell_mentioning_the_name_is_not_a_campaign(self):
        self.assertEqual(self._busy([
            (1, "/bin/zsh -c grep syz-manager /var/log/x"),
            (2, "/bin/zsh -c ./scripts/fuzz-campaign.py run notes.txt"),
        ]), [])

    def test_a_real_manager_and_supervisor_are_found(self):
        got = self._busy([
            (10, "/Users/Shared/fuzz-run/bin/syz-manager -config /x.cfg"),
            (11, "/usr/bin/python3 /Users/Shared/fuzz-run/scripts/fuzz-campaign.py run camp"),
        ])
        self.assertEqual([(w, p) for w, p, _ in got],
                         [("syz-manager", 10), ("supervisor", 11)])

    def test_our_own_process_is_skipped(self):
        self.assertEqual(self._busy([
            (os.getpid(), "/Users/Shared/fuzz-run/bin/syz-manager -config /x.cfg"),
        ]), [])

    def test_a_standalone_tool_on_the_device_is_found_whoever_runs_it(self):
        got = self._busy([
            (20, "/Users/wan/fuzz-eval/syz/bin/darwin_arm64/syz-gramcov -config /x.cfg -execs 8000"),
            (21, "/Users/Shared/fuzz-run/bin/darwin_arm64/syz-execprog -cover prog.syz"),
            (22, "/bin/zsh -c tail -f syz-gramcov.log"),          # a mention, not the tool
        ])
        self.assertEqual([(w, p) for w, p, _ in got],
                         [("syz-gramcov", 20), ("syz-execprog", 21)])

    def test_status_watch_is_not_a_running_campaign(self):
        self.assertEqual(self._busy([
            (12, "/usr/bin/python3 scripts/fuzz-campaign.py status camp -w"),
            (13, "/usr/bin/python3 scripts/fuzz-campaign.py doctor camp"),
        ]), [])


if __name__ == "__main__":
    unittest.main()


class RealClock(unittest.TestCase):
    """The 'real' budget clock: elapsed time since the config started, counting
    everything. Neither 'fuzz' nor 'wall' can express a window like 2pm-4pm --
    wall_seconds is occupancy (active+triage+overhead) and explicitly excludes
    time halted or idle, so a halted campaign's budget simply stops moving."""

    def _state(self, started_at=None, **clocks):
        s = {"config_started_at": started_at}
        s.update(clocks)
        return s

    def test_real_measures_elapsed_not_occupancy(self):
        # Started 90 minutes ago, but the campaign only ever ran 1 minute of
        # anything -- the rest was halted, rebooting, or powered off.
        from datetime import datetime, timezone
        stamp = datetime.fromtimestamp(
            time.time() - 5400, timezone.utc).astimezone().isoformat()
        s = self._state(stamp, active_seconds=60.0)
        d = {"clock": "real"}
        self.assertAlmostEqual(fc.budget_spent(s, d), 5400, delta=5)
        # the other clocks see only the minute that was actually spent
        self.assertEqual(fc.budget_spent(s, {"clock": "fuzz"}), 60.0)
        self.assertEqual(fc.budget_spent(s, {"clock": "wall"}), 60.0)

    def test_missing_stamp_is_zero_not_a_crash(self):
        self.assertEqual(fc.budget_spent(self._state(None), {"clock": "real"}), 0.0)
        self.assertEqual(fc.budget_spent(self._state("garbage"), {"clock": "real"}), 0.0)

    def test_advancing_config_clears_the_origin(self):
        # Each config gets its own window; roll_budget_clocks drops the stamp so
        # the next config stamps a fresh one.
        s = {"config_started_at": fc.now_iso(), "active_seconds": 10.0}
        fc.roll_budget_clocks(s)
        self.assertIsNone(s["config_started_at"])

    def test_real_is_a_valid_clock_choice(self):
        self.assertIn("real", fc.BUDGET_CLOCKS)


class ResultsCommitTest(unittest.TestCase):
    """fuzz-campaign hands results to fuzz-results.py, never blocking on it."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = mock.patch.object(fc, "STATE_DIR", Path(self._tmp.name))
        self.state_dir.start()
        self.s = {"name": "C", "current_config": "/cfg/K_x.cfg", "active_seconds": 10.0}
        self.d = {"results_repo": "/repo", "items": [{"config": "/cfg/K_x.cfg"}]}

    def tearDown(self):
        self.state_dir.stop()
        self._tmp.cleanup()

    def test_off_without_results_repo(self):
        with mock.patch.object(fc.subprocess, "run") as run, \
                mock.patch.object(fc.subprocess, "Popen") as popen:
            fc.results_commit(self.s, {"items": []}, "start")
            fc.results_commit(self.s, None, "start")
        run.assert_not_called()
        popen.assert_not_called()

    def test_restart_is_synchronous_and_skips_freq(self):
        with mock.patch.object(fc.subprocess, "run") as run:
            run.return_value.returncode = 0
            fc.results_commit(self.s, self.d, "restart")
        cmd = run.call_args[0][0]
        self.assertIn("--no-freq", cmd)
        self.assertEqual(cmd[cmd.index("--event") + 1], "restart")
        self.assertEqual(cmd[cmd.index("--tag-prefix") + 1], "C")
        self.assertEqual(cmd[cmd.index("--push") + 1], "detach")

    def test_poll_is_detached(self):
        with mock.patch.object(fc.subprocess, "Popen") as popen:
            fc.results_commit(self.s, self.d, "corpus", detach=True)
        self.assertTrue(popen.call_args[1]["start_new_session"])

    def test_multi_config_tags_are_per_config(self):
        self.d["items"].append({"config": "/cfg/K_y.cfg"})
        with mock.patch.object(fc.subprocess, "run") as run:
            run.return_value.returncode = 0
            fc.results_commit(self.s, self.d, "end")
        cmd = run.call_args[0][0]
        self.assertEqual(cmd[cmd.index("--tag-prefix") + 1], "C/K_x")
        self.assertEqual(cmd[cmd.index("--push") + 1], "wait")


class ActivityTest(unittest.TestCase):
    """What the box is doing, as one word with a start time. It is the line you
    read between two panics, when there is no time to type a command -- so it
    must be first on screen, survive a reboot, and keep its start time across
    the relaunch that follows one."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.state_dir = self.dir / "state"
        self.state_dir.mkdir()
        self._p = mock.patch.object(fc, "STATE_DIR", self.state_dir)
        self._p.start()

    def tearDown(self):
        self._p.stop()
        self._tmp.cleanup()

    def _status(self, s, cfg, colour=False):
        with mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "load_def",
                               lambda n: dict(fc.DEFAULTS, items=[
                                   {"config": str(cfg), "max_hours": 1}],
                                   name=n)), \
             mock.patch.object(fc, "inspect", lambda sid: {"found": False}), \
             mock.patch.object(fc, "free_gb", lambda: 100.0), \
             mock.patch.object(fc, "style", type(fc.style)(colour)):
            lines, _ = fc.status_lines("camp")
        return lines

    def test_unchanged_activity_keeps_its_start_time(self):
        s = fc.init_state("camp")
        self.assertTrue(fc.set_activity(s, "triaging", "advance 1/40"))
        t0 = s["activity_since"]
        self.assertFalse(fc.set_activity(s, "triaging", "advance 1/40"))
        self.assertEqual(s["activity_since"], t0)
        self.assertTrue(fc.set_activity(s, "triaging", "advance 2/40"))

    def test_halting_sets_the_activity_whichever_path_halted(self):
        """Eight places set status = "halted"; the save hook covers them all."""
        s = fc.init_state("camp")
        fc.set_activity(s, "fuzzing", "cfg")
        s["status"], s["halt_reason"] = "halted", "crash loop (15 crashes)"
        fc.save_state(s)
        self.assertEqual(s["activity"], "halted")
        self.assertEqual(s["activity_detail"], "crash loop (15 crashes)")
        on_disk = json.loads((self.state_dir / "camp.json").read_text())
        self.assertEqual(on_disk["activity"], "halted")

    def test_resume_says_it_is_waiting_for_the_driver(self):
        s = fc.init_state("camp")
        s["status"] = "halted"
        fc.save_state(s)
        with mock.patch.object(fc, "log", lambda m: None):
            fc._set_status("camp", "running")
        self.assertEqual(fc.load_state("camp")["activity"], "waiting")

    def test_status_puts_the_activity_second_with_its_duration(self):
        from datetime import datetime, timedelta, timezone
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "workdir": str(self.dir)})
        s = fc.init_state("camp")
        s.update(activity="triaging", activity_detail="bug S",
                 activity_since=(datetime.now(timezone.utc)
                                 - timedelta(minutes=12)).isoformat())
        lines = self._status(s, cfg)
        # The status IS the activity; there is no separate "running" line.
        self.assertEqual(lines[0], "campaign (item 1/1):")
        self.assertEqual(lines[1], "  name        : camp")
        self.assertTrue(lines[2].startswith("  status      : TRIAGING bug S"), lines[2])
        self.assertIn("for %s" % fc.fmt_hms(12 * 60 + 4), lines[2])
        self.assertNotIn("running", lines[2])
        # The old phase row is folded into it, and the block is grouped.
        self.assertFalse(any(ln.strip().startswith("phase") for ln in lines))
        self.assertIn("", lines)

    def test_status_colours_the_word_only_when_asked(self):
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "workdir": str(self.dir)})
        s = fc.init_state("camp")
        fc.set_activity(s, "fuzzing", "cfg")
        plain = self._status(s, cfg, colour=False)[2]
        coloured = self._status(s, cfg, colour=True)[2]
        self.assertNotIn("\033[", plain)
        self.assertIn("\033[32;1mFUZZING\033[0m cfg", coloured)   # green, word only

    def test_status_before_any_activity_falls_back_to_the_phase(self):
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "workdir": str(self.dir)})
        s = fc.init_state("camp")
        s.pop("activity")        # a state file written before activity existed
        head = self._status(s, cfg)[2]
        self.assertIn("NEW", head)                 # never started: says so, not "running"
        s["status"], s["phase"] = "running", "fuzzing"   # a state file from before activity existed
        head = self._status(s, cfg)[2]
        self.assertIn("running", head)
        self.assertIn("phase fuzzing", head)

    def test_a_campaign_is_new_until_the_driver_first_runs_it(self):
        s = fc.init_state("camp")
        self.assertEqual((s["status"], s["phase"]), ("new", None))
        d = dict(fc.DEFAULTS, name="camp", items=[{"config": "/a.cfg", "max_hours": 1 / 3600}])
        with mock.patch.object(fc, "STATE_DIR", self.state_dir), \
             mock.patch.object(fc, "RUN_DIR", self.state_dir), \
             mock.patch.object(fc, "load_def", lambda n: d), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "breaker", lambda *a: None), \
             mock.patch.object(fc, "reconcile_boot", lambda *a: None), \
             mock.patch.object(fc, "reconcile_gap", lambda *a, **k: None), \
             mock.patch.object(fc, "results_commit", lambda *a, **k: None), \
             mock.patch.object(fc, "log", lambda m: None), \
             mock.patch.object(fc, "ensure_running",
                               lambda st, cfg, dd=None: (_ for _ in ()).throw(RuntimeError("stop"))):
            fc.cmd_run("camp")
        self.assertEqual(s["phase"], "fuzzing")            # flipped at the first start

    def test_list_shows_the_activity(self):
        camps = self.dir / "camps"
        camps.mkdir()
        (camps / "camp.json").write_text("{}")
        s = fc.init_state("camp")
        fc.set_activity(s, "fuzzing", "cfg")
        buf = io.StringIO()
        with mock.patch.object(fc, "CAMPAIGN_DIR", camps), \
             mock.patch.object(fc, "load_def", lambda n: dict(fc.DEFAULTS, items=[], name=n)), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             contextlib.redirect_stdout(buf):
            fc.cmd_list()
        self.assertIn("FUZZING %s" % fc.fmt_hms(0), buf.getvalue())
        self.assertNotIn("running", buf.getvalue())   # the activity IS the status column


class GlanceTest(unittest.TestCase):
    """The two things that reach your eyes without a command: the Terminal
    window the driver opens at each start, and the notifications."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self._p = mock.patch.object(fc, "STATE_DIR", self.dir / "state")
        self._p.start()
        self._r = mock.patch.object(fc, "RUN_DIR", self.dir / "state")
        self._r.start()

    def tearDown(self):
        self._r.stop()
        self._p.stop()
        self._tmp.cleanup()

    def test_watch_window_is_written_and_opened_once(self):
        calls = []
        with mock.patch.object(fc, "gui_available", lambda: True), \
             mock.patch.object(fc, "watch_running", lambda n: False), \
             mock.patch.object(fc.subprocess, "run", lambda *a, **k: calls.append(a[0])):
            self.assertTrue(fc.open_watch_window("camp", dict(fc.DEFAULTS)))
        cmd = self.dir / "state" / "camp.watch.command"
        self.assertTrue(os.access(cmd, os.X_OK))
        self.assertIn("fuzz-campaign.py status camp -w", cmd.read_text())
        self.assertEqual(calls[0][:3], ["/usr/bin/open", "-a", "Terminal"])
        # A relaunch with a watch already on screen does not stack a second one.
        with mock.patch.object(fc, "gui_available", lambda: True), \
             mock.patch.object(fc, "watch_running", lambda n: True), \
             mock.patch.object(fc.subprocess, "run", lambda *a, **k: calls.append(a[0])):
            self.assertFalse(fc.open_watch_window("camp", dict(fc.DEFAULTS)))
        self.assertEqual(len(calls), 1)
        # And a campaign authored --no-watch-window never opens one.
        with mock.patch.object(fc, "gui_available", lambda: True), \
             mock.patch.object(fc.subprocess, "run", lambda *a, **k: calls.append(a[0])):
            self.assertFalse(fc.open_watch_window("camp", dict(fc.DEFAULTS, watch_window=False)))
        self.assertEqual(len(calls), 1)

    def test_watch_running_matches_only_a_watch_of_this_campaign(self):
        def with_procs(procs, name):
            with mock.patch.object(fc, "running_processes", lambda p: procs):
                return fc.watch_running(name)
        watch = [(1, "/usr/bin/python3 scripts/fuzz-campaign.py status camp -w")]
        self.assertTrue(with_procs(watch, "camp"))
        self.assertFalse(with_procs(watch, "cam"))
        self.assertTrue(with_procs([(2, "python3 fuzz-campaign.py status camp --watch")], "camp"))
        self.assertFalse(with_procs([(3, "python3 fuzz-campaign.py status camp")], "camp"))
        self.assertFalse(with_procs([(4, "python3 fuzz-campaign.py status camp2 -w")], "camp"))

    def test_notify_is_an_osascript_and_never_raises(self):
        calls = []
        with mock.patch.object(fc, "gui_available", lambda: True), \
             mock.patch.object(fc.subprocess, "run", lambda *a, **k: calls.append(a[0])):
            self.assertTrue(fc.notify("camp", "FUZZING", 'cfg "x"'))
        self.assertEqual(calls[0][:2], ["/usr/bin/osascript", "-e"])
        self.assertIn('title "fuzz-campaign camp"', calls[0][2])
        self.assertIn('subtitle "FUZZING"', calls[0][2])
        self.assertIn('cfg \\"x\\"', calls[0][2])            # quotes escaped, not injected

        def boom(*a, **k):
            raise OSError("no session")
        with mock.patch.object(fc, "gui_available", lambda: True), \
             mock.patch.object(fc.subprocess, "run", boom), \
             mock.patch.object(fc, "log", lambda m: None):
            self.assertFalse(fc.notify("camp", "HALTED", "x"))

    def test_gui_side_effects_are_off_outside_macos_or_when_opted_out(self):
        env = {k: v for k, v in os.environ.items() if k != "FUZZ_NO_GUI"}
        with mock.patch.dict(os.environ, env, clear=True):
            with mock.patch.object(fc.sys, "platform", "darwin"):
                self.assertTrue(fc.gui_available())
            with mock.patch.object(fc.sys, "platform", "linux"):
                self.assertFalse(fc.gui_available())
        with mock.patch.dict(os.environ, {"FUZZ_NO_GUI": "1"}), \
             mock.patch.object(fc.sys, "platform", "darwin"):
            self.assertFalse(fc.gui_available())

    def test_only_the_transitions_worth_looking_up_for_notify(self):
        posted = []
        with mock.patch.object(fc, "notify", lambda *a: posted.append(a[1])), \
             mock.patch.object(fc, "save_state", lambda st: None):
            s = fc.init_state("camp")
            for what in ("booting", "preparing", "fuzzing", "collecting", "triaging"):
                fc.set_activity(s, what, "x")
        self.assertEqual(posted, ["FUZZING", "TRIAGING"])


class TriageAdvanceActivityTest(unittest.TestCase):
    def test_an_advance_names_the_bug_stage_and_count(self):
        s = fc.init_state("camp")
        s.update(phase="triaging", triage_job="camp_t1", triage_bug_sig="S")
        d = dict(fc.DEFAULTS, triage_max_boots=40)
        posted = []
        with mock.patch.object(fc, "triage", lambda *a, **k: (0, "")), \
             mock.patch.object(fc, "triage_state", lambda job: {"stage": "MINIMIZE_CALLS"}), \
             mock.patch.object(fc, "route_triage_panics", lambda *a: None), \
             mock.patch.object(fc, "queue_second_bugs", lambda *a: None), \
             mock.patch.object(fc, "wait_for_stop", lambda *a: None), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "notify", lambda *a: posted.append(a[2])), \
             mock.patch.object(fc, "log", lambda m: None):
            fc.advance_triage(s, d)
        self.assertIn("bug S: advance 1/40, MINIMIZE_CALLS", posted)
        self.assertEqual(s["activity"], "triaging")
        self.assertEqual(s["activity_detail"], "bug S")      # per bug, not per advance


class HaltedHeadlineTest(unittest.TestCase):
    def test_a_halted_campaign_says_it_once(self):
        """Status, activity and halt reason used to be three lines saying the
        same thing; the halt reason is only repeated when it adds something."""
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            cfg = write_cfg(d, {"target": "darwin/arm64", "workdir": str(d)})
            s = fc.init_state("camp")
            s.update(status="halted", halt_reason="crash loop (15 crashes)")
            with mock.patch.object(fc, "STATE_DIR", d / "state"), \
                 mock.patch.object(fc, "load_state", lambda n: s), \
                 mock.patch.object(fc, "load_def", lambda n: dict(fc.DEFAULTS, items=[
                     {"config": str(cfg), "max_hours": 1}], name=n)), \
                 mock.patch.object(fc, "inspect", lambda sid: {"found": False}), \
                 mock.patch.object(fc, "free_gb", lambda: 100.0), \
                 mock.patch.object(fc, "style", type(fc.style)(False)):
                fc.save_state(s)                      # the hook sets activity=halted
                lines, _ = fc.status_lines("camp")
        self.assertTrue(lines[2].startswith(
            "  status      : HALTED/CRASH-LOOP crash loop (15 crashes)"), lines[2])
        self.assertEqual(sum("crash loop (15" in ln for ln in lines), 1)
        # one scope per block: campaign-wide counters live under the campaign header
        self.assertLess(lines.index("  crashes     : 0"), lines.index("  time breakdown:"))

    def test_the_kind_of_stop_is_read_from_the_reason(self):
        """Every halt path writes a reason in its own words; the kind is what
        you need first, so it is recognised from them rather than stored."""
        for reason, kind in [
                ("brake: /Users/Shared/fuzz-run/STOP -- boot loop 03:12", "brake"),
                ("halted by user", "user"), ("stopped by user", "user"),
                ("crash loop (15 crashes in a row before 50 programs executed)", "crash-loop"),
                ("low disk (12.0GB free < 20.0GB)", "disk"),
                ("syz-manager failed to start 5 times in a row (died before ...)", "startup"),
                ("triage stuck on S after 40 boots (job j)", "triage"),
                ("triage job j hung and the box must be rebooted, but ...", "triage"),
                ("every item reached max_crashes", "max_crashes"),
                ("could not start session for x.cfg", "error"), (None, "?"),
                ("could not start session for x.cfg: http 127.0.0.1:56758 still busy after 6 "
                 "retries; not rebooting: pid 9 listens on port 56758: python3 triage.py run",
                 "port")]:
            self.assertEqual(fc.halt_kind(reason), kind, reason)
        s = fc.init_state("camp")
        s.update(activity="halted", halt_reason="brake: STOP")
        self.assertEqual(fc.activity_word(s), "HALTED/BRAKE")


class StopPlanTest(unittest.TestCase):
    """What is left of the current config's budget, named by its clock."""

    def _d(self, clock="fuzz", hours=24):
        return dict(fc.DEFAULTS, clock=clock,
                    items=[{"config": "/c/cfg.cfg", "max_hours": hours}])

    def test_fuzz_clock_counts_fuzzing_left(self):
        s = fc.init_state("camp")
        s["active_seconds"] = 6 * 3600
        self.assertEqual(fc.stop_plan(s, self._d()),
                         "%s / %s (fuzzing)" % (fc.fmt_hms(18 * 3600), fc.fmt_hms(24 * 3600)))
        self.assertEqual(fc.stop_plan(s, self._d(clock="wall")),
                         "%s / %s (total)" % (fc.fmt_hms(18 * 3600), fc.fmt_hms(24 * 3600)))

    def test_real_clock_names_the_moment(self):
        from datetime import datetime, timedelta, timezone
        s = fc.init_state("camp")
        t0 = datetime.now(timezone.utc) - timedelta(hours=1)
        s["config_started_at"] = t0.isoformat()
        self.assertEqual(fc.stop_plan(s, self._d(clock="real", hours=2)),
                         "at %s (%s, real)" % (fc.timefmt.fmt_epoch(t0.timestamp() + 7200, short=True),
                                                fc.fmt_hms(7200)))

    def test_a_stopped_campaign_has_nothing_left(self):
        s = fc.init_state("camp")
        s["status"] = "halted"
        self.assertIsNone(fc.stop_plan(s, self._d()))

    def test_status_and_list_show_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            cfg = write_cfg(d, {"target": "darwin/arm64", "workdir": str(d)})
            camps = d / "camps"
            camps.mkdir()
            (camps / "camp.json").write_text("{}")
            s = fc.init_state("camp")
            s["current_config"] = str(cfg)
            fc.set_activity(s, "fuzzing", "cfg", save=False)
            buf = io.StringIO()
            with mock.patch.object(fc, "STATE_DIR", d / "state"), \
                 mock.patch.object(fc, "CAMPAIGN_DIR", camps), \
                 mock.patch.object(fc, "load_state", lambda n: s), \
                 mock.patch.object(fc, "load_def", lambda n: dict(
                     fc.DEFAULTS, clock="fuzz", items=[
                         {"config": str(cfg), "max_hours": 1}], name=n)), \
                 mock.patch.object(fc, "inspect", lambda sid: {"found": False}), \
                 mock.patch.object(fc, "free_gb", lambda: 100.0), \
                 mock.patch.object(fc, "style", type(fc.style)(False)), \
                 contextlib.redirect_stdout(buf):
                lines, _ = fc.status_lines("camp")
                fc.cmd_list()
        self.assertTrue(lines[3].startswith("  updated     : "), lines[3])
        # Under the config header: it is this config's budget, not the campaign's end.
        self.assertIn("  stop        : %s / %s (fuzzing)" % (fc.fmt_hms(3600), fc.fmt_hms(3600)),
                      lines)
        self.assertLess(lines.index("config:"),
                        lines.index("  stop        : %s / %s (fuzzing)" % (fc.fmt_hms(3600), fc.fmt_hms(3600))))
        self.assertIn("  fuzzed      : %s  (prep %s, triage %s, reboots %s)" % ((fc.fmt_hms(0),) * 4),
                      lines)
        self.assertIn("STOP ", buf.getvalue())
        self.assertNotIn("THEN", buf.getvalue())
        self.assertIn("%s / %s (fuzzing)" % (fc.fmt_hms(3600), fc.fmt_hms(3600)), buf.getvalue())


class BasicBlocksTest(unittest.TestCase):
    """Coverage in status is basic blocks from the cover logs. The manager's
    `coverage` stat is its signal count and used to be printed under that name."""

    def test_note_coverage_keeps_the_max_per_config(self):
        s = fc.init_state("camp")
        fc.note_coverage(s, "a", {"bb_all": 300})
        fc.note_coverage(s, "a", {"bb_all": 250})       # a pruned archive: not a loss
        fc.note_coverage(s, "b", {"bb_all": 40})
        fc.note_coverage(s, "b", {})                     # no cover log: nothing to say
        self.assertEqual(s["bb_covered"], {"a": 300, "b": 40})
        fc.note_coverage(s, "a", {"exec_lifetime": 5000})
        fc.note_coverage(s, "a", {"exec_lifetime": 4000})
        self.assertEqual(s["exec_by_config"], {"a": 5000})

    def _status(self, s, cfg, live):
        with mock.patch.object(fc, "STATE_DIR", cfg.parent / "state"), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "load_def", lambda n: dict(fc.DEFAULTS, items=[
                 {"config": str(cfg), "max_hours": 1}], name=n)), \
             mock.patch.object(fc, "inspect", lambda sid: live), \
             mock.patch.object(fc, "free_gb", lambda: 100.0), \
             mock.patch.object(fc, "style", type(fc.style)(False)):
            return fc.status_lines("camp")[0]

    def test_status_reads_blocks_from_the_logs_and_names_the_signal_stat(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = write_cfg(Path(tmp), {"target": "darwin/arm64", "workdir": tmp})
            s = fc.init_state("camp")
            s.update(session_id="a", current_config=str(cfg), bb_covered={"a": 900, "b": 40})
            s["exec_by_config"] = {"a": 40000000}
            s["active_seconds"] = 48117004 / 62.0
            lines = self._status(s, cfg, {"found": True, "bb_all": 1204, "bb_run": 317,
                                          "coverage": 9412, "exec_total": 1214880,
                                          "exec_lifetime": 48117004, "rate": 78})
            rows = {ln.split(":")[0].strip(): ln for ln in lines if ":" in ln}
            self.assertIn("317 (total: 1,204)", rows["basic blocks"])
            self.assertIn("1,214,880 (total: 48,117,004)", rows["exec total"])
            self.assertIn("78/s now, 62/s average", rows["exec rate"])
            self.assertIn("b 40", rows["earlier cfgs"])
            self.assertIn("9412  (syz-manager's coverage stat, not blocks)", rows["signal"])
            self.assertNotIn("coverage", rows)
            # Manager gone (post-crash, or a halted campaign): the recorded max stands.
            s["last_exec_total"] = 1214880
            lines = self._status(s, cfg, {"found": False})
            rows = {ln.split(":")[0].strip(): ln for ln in lines if ":" in ln}
            self.assertIn("- (total: 900)", rows["basic blocks"])
            self.assertIn("1,214,880 (total: 40,000,000)", rows["exec total"])


class TriageBlockTest(unittest.TestCase):
    """The triage block: one fact per row, read from the job's checkpoint."""

    def _lines(self, job_state, boots=7):
        s = fc.init_state("camp")
        s.update(phase="triaging", triage_job="j", triage_boots=boots)
        rows = []
        with mock.patch.object(fc, "triage_state", lambda job: job_state):
            return fc.triage_lines(s, dict(fc.DEFAULTS, triage_max_boots=40),
                                   lambda *a: rows.append(a))

    def test_minimization_stage(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "call_state.json").write_text(json.dumps(
                {"n_units": 40, "memo": {"a": True, "b": False, "c": False},
                 "attempting": "ff", "untestable": ["x"]}))
            lines = self._lines({"stage": "MINIMIZE_CALLS", "dir": tmp,
                                 "incidents": [{}, {"other": True}], "hangs": [{}],
                                 "other_bugs": {"beef01": {}}})
        self.assertEqual(lines[0], "  triage (job j, boot 7 / 40):")
        got = {ln.split(":")[0].strip(): ln.split(": ", 1)[1] for ln in lines[1:]}
        self.assertEqual(got["stage"], "MINIMIZE_CALLS")
        self.assertEqual(got["progress"],
                         "3 subsets tested for 40 calls, 1 crashing  (1 over the 64-call limit)")
        self.assertEqual(got["other bugs"], "1 panic(s): beef01")
        self.assertNotIn("panics", got)       # the target's panics are the "crashed" count
        self.assertEqual(got["hangs"], "1")

    def test_replay_stage_and_a_job_not_started(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "replay_state.json").write_text(json.dumps(
                {"pending": "verify", "pending_slot": "slot_0002", "slots": 5}))
            lines = self._lines({"stage": "REPLAY_RING", "dir": tmp, "incidents": []})
        self.assertIn("    progress    : verify pass at slot slot_0002 of 5 slots", lines)
        lines = self._lines(None, boots=1)
        self.assertIn("    stage       : starting", lines)
        self.assertEqual(lines[0], "  triage (job j, boot 1 / 40):")


class AnomalyColourTest(unittest.TestCase):
    """Colour marks anomalies only; normal rows stay plain, and strings that
    double as notification bodies are never coloured."""

    def test_kext_mismatch_is_coloured_for_status_only(self):
        inc = {"at": "2026-10-19T10:00:00+00:00", "kind": "crash", "config": "/c/x.cfg",
               "ran_seconds": 5, "crashing_kext": "IOSurface", "kext_match": False,
               "fuzzed_kext": "AppleSMC"}
        with mock.patch.object(fc, "style", type(fc.style)(True)):
            self.assertNotIn("\033[", fc.incident_line(inc))            # notification body
            self.assertIn("\033[33;1m (NOT the fuzzed AppleSMC)\033[0m",
                          fc.incident_line(inc, colour=True))

    def test_stale_state_and_dead_manager_under_fuzzing_go_red(self):
        from datetime import datetime, timedelta, timezone
        with tempfile.TemporaryDirectory() as tmp:
            cfg = write_cfg(Path(tmp), {"target": "darwin/arm64", "workdir": tmp})
            s = fc.init_state("camp")
            s.update(status="running", session_id="a", current_config=str(cfg), activity="fuzzing",
                     activity_since=fc.now_iso(),
                     updated_at=(datetime.now(timezone.utc) - timedelta(hours=1)).isoformat())
            live = {"found": True, "pid_alive": False, "http": "127.0.0.1:1"}
            with mock.patch.object(fc, "STATE_DIR", Path(tmp) / "state"), \
                 mock.patch.object(fc, "load_state", lambda n: s), \
                 mock.patch.object(fc, "load_def", lambda n: dict(fc.DEFAULTS, items=[
                     {"config": str(cfg), "max_hours": 1}], name=n)), \
                 mock.patch.object(fc, "inspect", lambda sid: live), \
                 mock.patch.object(fc, "free_gb", lambda: 100.0), \
                 mock.patch.object(fc, "style", type(fc.style)(True)):
                lines, _ = fc.status_lines("camp")
                s["activity"] = "triaging"
                s["updated_at"] = fc.now_iso()
                calm, _ = fc.status_lines("camp")
        rows = {ln.split(":")[0].strip(): ln for ln in lines if ":" in ln}
        self.assertIn("\033[31;1m", rows["updated"])
        self.assertIn("\033[31;1mdown\033[0m", rows["manager"])
        self.assertNotIn("web ui", rows)                     # nothing is serving
        rows = {ln.split(":")[0].strip(): ln for ln in calm if ":" in ln}
        self.assertNotIn("\033[", rows["updated"])
        self.assertNotIn("\033[", rows["manager"])         # expected while triaging


class QuarantineViewTest(unittest.TestCase):
    """What the quarantine took out of the search space: one line in status,
    the full picture from `quarantine <name>`."""

    def _qs(self):
        qs = fc.qm.init_state(config="/c/x.cfg")
        fc.qm.on_crash(qs, "HARD1")                                    # suspect
        fc.qm.on_crash(qs, "HARD1", seq=["syz_IOConnectCallMethod$X_5"])  # confirmed HARD
        fc.qm.on_crash(qs, "SOFT1")
        fc.qm.on_crash(qs, "SOFT1", seq=["syz_IOConnectCallMethod$X_2",
                                         "syz_IOConnectCallMethod$X_7"])  # SOFT group
        fc.qm.on_crash(qs, "NEW1")                                     # still suspect
        return qs

    def test_summary_counts_what_is_benched_and_why(self):
        self.assertEqual(fc.quarantine_summary(fc.qm.init_state()), "none")
        self.assertEqual(fc.quarantine_summary(fc.qm.init_state(), 38), "0 / 38 disabled")
        self.assertEqual(fc.quarantine_summary(self._qs()),
                         "2 disabled (1 hard, 1 soft), 1 suspect")
        self.assertEqual(fc.quarantine_summary(self._qs(), 38),
                         "2 / 38 disabled (1 hard, 1 soft), 1 suspect")

    def test_benchable_syscalls_resolves_globs_and_skips_service_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sys/darwin").mkdir(parents=True)
            (root / "sys/darwin/iokit_X.txt").write_text(
                "syz_IOServiceOpen$X_Client(name ptr[in, string])\n"
                "syz_IOConnectCallMethod$X_Client_0(c connection)\n"
                "syz_IOConnectCallMethod$X_Client_1(c connection)\n"
                "syz_IOConnectTrap$X_Client_0(c connection)\n"
                "\tnot_a_syscall(indented)\n"
                "syz_IOConnectCallMethod$Y_Client_0(c connection)\n")
            cfg = write_cfg(root, {"target": "darwin/arm64", "enable_syscalls": [
                "syz_IOServiceOpen$X_Client", "syz_IOConnectCallMethod$X_Client_*",
                "syz_IOConnectTrap$X_Client_0"]})
            with mock.patch.object(fc, "REPO_ROOT", root):
                self.assertEqual(fc.benchable_syscalls(str(cfg)), [
                    "syz_IOConnectCallMethod$X_Client_0", "syz_IOConnectCallMethod$X_Client_1",
                    "syz_IOConnectTrap$X_Client_0"])
            with mock.patch.object(fc, "REPO_ROOT", root / "elsewhere"):
                self.assertIsNone(fc.benchable_syscalls(str(cfg)))   # no descriptions here

    def test_benchable_syscalls_include_the_connection_props_call(self):
        # syz_IOConnectSetCFProperties drives an open connection like a method,
        # so a culprit ending on one can bench it; the service form cannot be.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sys/darwin").mkdir(parents=True)
            (root / "sys/darwin/iokit_X.txt").write_text(
                "syz_IOConnectCallMethod$X_Client_0(c connection)\n"
                "syz_IOConnectSetCFProperties$X_Client(c connection)\n"
                "syz_IORegistryEntrySetCFProperties$X(name ptr[in, string])\n")
            cfg = write_cfg(root, {"target": "darwin/arm64", "enable_syscalls": [
                "syz_IOConnectCallMethod$X_Client_0", "syz_IOConnectSetCFProperties$X_Client",
                "syz_IORegistryEntrySetCFProperties$X"]})
            with mock.patch.object(fc, "REPO_ROOT", root):
                self.assertEqual(fc.benchable_syscalls(str(cfg)), [
                    "syz_IOConnectCallMethod$X_Client_0", "syz_IOConnectSetCFProperties$X_Client"])

    def test_detailed_view_is_one_row_per_crash_with_short_selectors(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = write_cfg(Path(tmp), {"target": "darwin/arm64"})
            with mock.patch.object(fc, "STATE_DIR", Path(tmp) / "state"), \
                 mock.patch.object(fc, "benchable_syscalls", lambda c: None):
                lines = fc.quarantine_lines(str(cfg), self._qs())
        self.assertEqual(lines[0], "quarantine for target : 2 disabled (1 hard, 1 soft), 1 suspect")
        self.assertEqual(lines[1], "  selectors are syz_IOConnectCallMethod$<name>")
        rows = {ln.split()[0]: ln.split() for ln in lines if ln.startswith("  ") and
                ln.split() and ln.split()[0] in ("HARD1", "SOFT1", "NEW1")}
        self.assertEqual(rows["HARD1"][1:], ["HARD", "disabled", "2", "X_5*"])
        self.assertEqual(rows["SOFT1"][1:], ["SOFT", "rotating", "2", "X_2*,", "X_7"])
        self.assertEqual(rows["NEW1"][1:], ["SUSPECT", "watching", "1", "-"])
        i = lines.index("  disabled now (2):")
        self.assertEqual(lines[i + 1:i + 3], ["    X_2", "    X_5"])
        self.assertTrue(lines[-1].startswith("  state        : "), lines[-1])
        self.assertFalse(any("escaped" in ln for ln in lines))   # column only when nonzero

    def test_short_selectors_keep_kinds_apart_only_when_mixed(self):
        short, header = fc.short_selectors(["syz_IOConnectCallMethod$A_2", "syz_IOConnectCallMethod$B_2"])
        self.assertEqual(short, {"syz_IOConnectCallMethod$A_2": "A_2", "syz_IOConnectCallMethod$B_2": "B_2"})
        self.assertEqual(header, "selectors are syz_IOConnectCallMethod$<name>")
        short, header = fc.short_selectors(["syz_IOConnectCallMethod$A_2", "syz_IOConnectTrap$A_2"])
        self.assertEqual(short, {"syz_IOConnectCallMethod$A_2": "call$A_2",
                                 "syz_IOConnectTrap$A_2": "trap$A_2"})
        self.assertIn("call$ = syz_IOConnectCallMethod$", header)


class ManagerRowTest(unittest.TestCase):
    def test_a_live_manager_shows_its_pid_and_executors(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = write_cfg(Path(tmp), {"target": "darwin/arm64", "workdir": tmp})
            s = fc.init_state("camp")
            s.update(session_id="a", current_config=str(cfg), activity="fuzzing",
                     activity_since=fc.now_iso())
            live = {"found": True, "pid_alive": True, "pid": 4120, "executors": 2,
                    "http": "127.0.0.1:56741"}
            with mock.patch.object(fc, "STATE_DIR", Path(tmp) / "state"), \
                 mock.patch.object(fc, "load_state", lambda n: s), \
                 mock.patch.object(fc, "load_def", lambda n: dict(fc.DEFAULTS, items=[
                     {"config": str(cfg), "max_hours": 1}], name=n)), \
                 mock.patch.object(fc, "inspect", lambda sid: live), \
                 mock.patch.object(fc, "free_gb", lambda: 100.0), \
                 mock.patch.object(fc, "style", type(fc.style)(False)):
                lines, _ = fc.status_lines("camp")
        self.assertIn("  manager     : pid 4120, 2 executor(s) live", lines)
        self.assertIn("  web ui      : http://127.0.0.1:56741", lines)


class BenchableMemoTest(unittest.TestCase):
    def test_descriptions_are_parsed_once_until_something_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sys/darwin").mkdir(parents=True)
            desc = root / "sys/darwin/iokit_X.txt"
            desc.write_text("syz_IOConnectCallMethod$X_0(c connection)\n")
            cfg = write_cfg(root, {"target": "darwin/arm64",
                                   "enable_syscalls": ["syz_IOConnectCallMethod$X_*"]})
            reads = []
            real = Path.read_text

            def counting(self, *a, **k):
                if self.name == "iokit_X.txt":
                    reads.append(self.name)
                return real(self, *a, **k)
            with mock.patch.object(fc, "REPO_ROOT", root), \
                 mock.patch.object(fc, "_BENCHABLE_MEMO", {}), \
                 mock.patch.object(Path, "read_text", counting):
                self.assertEqual(len(fc.benchable_syscalls(str(cfg))), 1)
                self.assertEqual(len(fc.benchable_syscalls(str(cfg))), 1)
                self.assertEqual(len(reads), 1)                 # second call: memo
                desc.write_text("syz_IOConnectCallMethod$X_0(c connection)\n"
                                "syz_IOConnectCallMethod$X_1(c connection)\n")
                os.utime(desc, (time.time() + 5, time.time() + 5))  # mtime moves
                self.assertEqual(len(fc.benchable_syscalls(str(cfg))), 2)
                self.assertEqual(len(reads), 2)


class IncidentTableTest(unittest.TestCase):
    def _inc(self, cfg="/c/a.cfg", **kw):
        inc = {"at": "2026-10-19T10:00:00+00:00", "kind": "crash", "config": cfg,
               "ran_seconds": 84, "panic_evidence": True, "signature": "3f2a9c01",
               "bug_ids": ["BUG-0007"], "crashing_kext": "AppleSMC", "kext_match": True,
               "decision": "triage", "triage_job": "camp_t1"}
        inc.update(kw)
        return inc

    def test_one_row_per_incident_with_the_mismatch_marked(self):
        lines = fc.incident_table([self._inc(),
                                   self._inc(crashing_kext="IOSurface", kext_match=False,
                                             decision="suspect", triage_job=None)])
        self.assertEqual(lines[0].split(), ["when", "kind", "ran", "sig", "bug", "kext", "decision"])
        self.assertEqual(lines[1].split()[2:], ["crash", "84s", "3f2a9c01", "BUG-0007", "AppleSMC",
                                                "triage", "camp_t1"])
        self.assertIn("IOSurface (NOT fuzzed)  suspect", lines[2])

    def test_a_plan_job_shows_as_its_short_name(self):
        # A plan campaign's job is addressed by its path; status and the
        # notification body say 't1', the way the triage block already does.
        job = "/tree/campaigns/camp/a/a-1/triage/t1"
        self.assertTrue(fc.incident_table([self._inc(triage_job=job)])[1].endswith("triage t1"))
        self.assertTrue(fc.incident_line(self._inc(triage_job=job)).endswith("-> triage t1"))
        with mock.patch.object(fc, "style", type(fc.style)(True)):
            coloured = fc.incident_table([self._inc(kext_match=False)], colour=True)
        self.assertIn("\033[33;1m (NOT fuzzed)\033[0m", coloured[1])

    def test_config_column_only_for_a_sweep(self):
        one = fc.incident_table([self._inc(), self._inc()])
        self.assertNotIn("config", one[0])
        two = fc.incident_table([self._inc(), self._inc(cfg="/c/b.cfg")])
        self.assertEqual(two[0].split()[2], "config")
        self.assertIn("  b  ", two[2])

    def test_startup_and_no_report_fall_back_to_what_is_known(self):
        lines = fc.incident_table([
            self._inc(kind="startup", signature=None, bug_ids=None, crashing_kext=None,
                      decision=None, triage_job=None, panic_evidence=False,
                      log_tail="SYZFAIL: shmem open failed"),
            self._inc(decision=None, triage_job=None, panic_evidence=False)])
        self.assertIn("SYZFAIL: shmem open failed", lines[1])
        self.assertIn("(no panic report)", lines[2])


class ProgressSeriesTest(unittest.TestCase):
    """The sampled progress series: the only time axis for blocks (the cover
    log carries none) and for programs across manager restarts."""

    def test_a_poll_appends_one_sample_and_skips_when_there_is_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            s = fc.init_state("camp")
            s["active_seconds"] = 1234.6
            info = {"workdir": tmp, "exec_lifetime": 5000, "bb_all": 300}
            self.assertTrue(fc.record_progress(s, info, now=1000.4))
            self.assertFalse(fc.record_progress(s, {"workdir": tmp}, now=1010))
            self.assertFalse(fc.record_progress(s, {"exec_lifetime": 1}, now=1020))  # no workdir
            self.assertTrue(fc.record_progress(s, dict(info, bb_all=320), now=1600))
            rows = fc.progress_samples(tmp)
        self.assertEqual(rows, [{"at": 1000, "fuzz_s": 1235, "exec": 5000, "blocks": 300},
                                {"at": 1600, "fuzz_s": 1235, "exec": 5000, "blocks": 320}])

    def test_trend_is_the_growth_over_the_window_of_recent_samples(self):
        with tempfile.TemporaryDirectory() as tmp:
            s = fc.init_state("camp")
            for at, ex, bb in ((0, 100, 10), (600, 700, 12), (3000, 3000, 20), (3600, 3600, 25)):
                fc.record_progress(s, {"workdir": tmp, "exec_lifetime": ex, "bb_all": bb}, now=at)
            # window of 1h ending at the newest sample (3600): the sample at 0 is
            # on the edge and counts; the span shown is the real one
            self.assertEqual(fc.progress_trend(tmp, "blocks", now=3600),
                             "  +15 / %s" % fc.fmt_hms(3600))
            self.assertEqual(fc.progress_trend(tmp, "exec", window=1800, now=3600),
                             "  +600 / %s" % fc.fmt_hms(600))
            # samples older than the window: nothing to say rather than a stale number
            self.assertEqual(fc.progress_trend(tmp, "blocks", now=3600 + 7200), "")
            # one sample is not a trend
            with tempfile.TemporaryDirectory() as tmp2:
                fc.record_progress(s, {"workdir": tmp2, "exec_lifetime": 1, "bb_all": 1}, now=5)
                self.assertEqual(fc.progress_trend(tmp2, "blocks", now=10), "")

    def test_status_rows_carry_the_trend(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = write_cfg(Path(tmp), {"target": "darwin/arm64", "workdir": tmp})
            s = fc.init_state("camp")
            s.update(session_id="a", current_config=str(cfg), activity="fuzzing",
                     activity_since=fc.now_iso())
            now = time.time()
            for dt, ex, bb in ((-1800, 1000, 100), (-900, 2000, 110), (-10, 3000, 115)):
                fc.record_progress(s, {"workdir": tmp, "exec_lifetime": ex, "bb_all": bb},
                                   now=now + dt)
            live = {"found": True, "pid_alive": True, "pid": 1, "executors": 1,
                    "exec_total": 500, "exec_lifetime": 3000, "bb_all": 115, "bb_run": 15}
            with mock.patch.object(fc, "STATE_DIR", Path(tmp) / "state"), \
                 mock.patch.object(fc, "load_state", lambda n: s), \
                 mock.patch.object(fc, "load_def", lambda n: dict(fc.DEFAULTS, items=[
                     {"config": str(cfg), "max_hours": 1}], name=n)), \
                 mock.patch.object(fc, "inspect", lambda sid: live), \
                 mock.patch.object(fc, "free_gb", lambda: 100.0), \
                 mock.patch.object(fc, "style", type(fc.style)(False)):
                lines, _ = fc.status_lines("camp")
        rows = {ln.split(":")[0].strip(): ln for ln in lines if ":" in ln}
        self.assertIn("500 (total: 3,000)  +2000 / %s" % fc.fmt_hms(1790), rows["exec total"])
        self.assertIn("15 (total: 115)  +15 / %s" % fc.fmt_hms(1790), rows["basic blocks"])


class SchedulerLoopTest(unittest.TestCase):
    """Phase 1 of the redesign: state keyed by item id, the loop driven by
    lib.schedule, operator verbs as requests the runner applies."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.state_dir = self.dir / "state"
        self.state_dir.mkdir()
        self._run_dir = mock.patch.object(fc, "RUN_DIR", self.state_dir)
        self._run_dir.start()

    def tearDown(self):
        self._run_dir.stop()
        self._tmp.cleanup()

    def _run(self, s, configs, supervise=None, calls=None):
        d = dict(fc.DEFAULTS, name="camp",
                 items=[{"config": c, "max_hours": 1} for c in configs])
        started = []
        calls = calls if calls is not None else []
        n = {"ensure": 0}

        def fake_ensure(st, cfg, dd=None):
            started.append(cfg)
            n["ensure"] += 1
            st["session_id"] = fc.config_id(cfg)
            if supervise is None or n["ensure"] > len(supervise):
                st["status"] = "halted"            # stop after the scripted outcomes
                raise RuntimeError("stop here")

        outcomes = list(supervise or [])

        def fake_supervise(*a):
            o = outcomes.pop(0)
            return o() if callable(o) else o
        with mock.patch.object(fc, "STATE_DIR", self.state_dir), \
             mock.patch.object(fc, "load_def", lambda name: d), \
             mock.patch.object(fc, "load_state", lambda name: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "brake_held", lambda name: None), \
             mock.patch.object(fc, "breaker", lambda *a: None), \
             mock.patch.object(fc, "reconcile_boot", lambda *a: None), \
             mock.patch.object(fc, "reconcile_gap", lambda *a, **k: None), \
             mock.patch.object(fc, "results_commit", lambda *a, **k: None), \
             mock.patch.object(fc, "inspect", lambda sid: {"found": False}), \
             mock.patch.object(fc, "session", lambda *a, **k: calls.append(a) or (0, "")), \
             mock.patch.object(fc, "supervise", fake_supervise), \
             mock.patch.object(fc, "ensure_running", fake_ensure), \
             mock.patch.object(fc, "log", lambda m: None):
            fc.cmd_run("camp")
        return started

    def test_items_are_keyed_by_id_and_the_cursor_is_derived(self):
        s = fc.init_state("camp")
        self.assertEqual(self._run(s, ["/a.cfg", "/b.cfg"]), ["/a.cfg"])
        self.assertEqual(s["item_order"], ["a-1", "b-1"])
        self.assertEqual(s["items"]["a-1"]["status"], "running")
        self.assertEqual(s["items"]["b-1"]["status"], "pending")
        self.assertEqual(s["cursor"], 0)

    def test_a_repeated_config_is_two_items(self):
        s = fc.init_state("camp")
        self._run(s, ["/a.cfg", "/a.cfg"])
        self.assertEqual(s["item_order"], ["a-1", "a-2"])

    def test_a_skip_request_leaves_a_pending_item_out(self):
        s = fc.init_state("camp")
        fc.req.append(self.state_dir / "camp.requests.json", "skip", "a-1")
        self.assertEqual(self._run(s, ["/a.cfg", "/b.cfg"]), ["/b.cfg"])
        self.assertEqual((s["items"]["a-1"]["status"], s["items"]["a-1"]["reason"]),
                         ("skipped", "skip"))
        self.assertEqual(fc.req.pending(self.state_dir / "camp.requests.json"), [])

    def test_a_next_request_ends_the_running_item_and_keeps_the_rest(self):
        s = fc.init_state("camp")
        calls = []

        def operator_types_next():
            # the request arrives while the item fuzzes; supervise hands back
            fc.req.append(self.state_dir / "camp.requests.json", "next")
            return "request"
        started = self._run(s, ["/a.cfg", "/b.cfg"], supervise=[operator_types_next], calls=calls)
        self.assertEqual(started, ["/a.cfg", "/b.cfg"])
        self.assertEqual((s["items"]["a-1"]["status"], s["items"]["a-1"]["reason"]),
                         ("done", "next"))
        self.assertEqual(s["cursor"], 1)

    def test_a_skip_of_the_running_item_keeps_it_skipped_with_its_record(self):
        s = fc.init_state("camp")
        s["active_seconds"] = 600.0
        s["incidents"] = [{"item": "a-1", "kind": "crash", "bug_ids": ["BUG-0001"]}]

        def operator_skips_the_running_item():
            fc.req.append(self.state_dir / "camp.requests.json", "skip", "a-1")
            return "request"
        started = self._run(s, ["/a.cfg", "/b.cfg"], supervise=[operator_skips_the_running_item])
        self.assertEqual(started, ["/a.cfg", "/b.cfg"])
        rec = s["items"]["a-1"]
        self.assertEqual((rec["status"], rec["reason"]), ("skipped", "skip"))
        # left out of the samples, but what it ran and found is on record
        self.assertEqual(rec["clocks"]["active_seconds"], 600)
        self.assertEqual((rec["crashes"], rec["bug_ids"]), (1, ["BUG-0001"]))

    def test_a_next_that_arrives_between_restarts_still_cuts_the_running_item(self):
        """A crash-restart passes through the loop top; a request taken there
        must apply to the item that was running, not be dropped."""
        s = fc.init_state("camp")
        s["items"] = {"a-1": {"config": "/a.cfg", "status": "running"},
                      "b-1": {"config": "/b.cfg", "status": "pending"}}
        s["item_order"] = ["a-1", "b-1"]
        fc.req.append(self.state_dir / "camp.requests.json", "next")
        self.assertEqual(self._run(s, ["/a.cfg", "/b.cfg"]), ["/b.cfg"])
        self.assertEqual((s["items"]["a-1"]["status"], s["items"]["a-1"]["reason"]), ("done", "next"))

    def test_a_next_with_nothing_running_does_not_cut_the_item_about_to_start(self):
        s = fc.init_state("camp")
        fc.req.append(self.state_dir / "camp.requests.json", "next")
        self.assertEqual(self._run(s, ["/a.cfg", "/b.cfg"]), ["/a.cfg"])
        self.assertEqual(s["items"]["a-1"]["status"], "running")

    def test_a_halt_request_halts_the_campaign(self):
        s = fc.init_state("camp")
        fc.req.append(self.state_dir / "camp.requests.json", "halt")
        self.assertEqual(self._run(s, ["/a.cfg"]), [])
        self.assertEqual(s["status"], "halted")
        self.assertIn("halted by user", s["halt_reason"])    # halt_kind: user

    def test_legacy_state_is_backfilled_from_the_positional_cursor(self):
        s = fc.init_state("camp")
        s.update(cursor=1, current_config="/b.cfg", status="running",
                 abandoned=[{"config": "/c.cfg", "reason": "max", "at": None}])
        d = dict(fc.DEFAULTS, items=[{"config": c, "max_hours": 1 / 3600}
                                     for c in ("/a.cfg", "/b.cfg", "/c.cfg")])
        order = fc.ensure_items(s, d)
        self.assertEqual(order, ["a-1", "b-1", "c-1"])
        self.assertEqual([s["items"][i]["status"] for i in order], ["done", "running", "abandoned"])
        self.assertEqual(fc.derived_cursor(s), 1)
        # advancing an item-keyed state derives the cursor rather than stepping it
        fc.end_item(s, "b-1", "max_hours")
        self.assertEqual((s["items"]["b-1"]["status"], s["cursor"]), ("done", 3))

    def test_a_halt_seen_while_supervising_is_persisted(self):
        """wait_for_stop returned "halted" without setting the status, so the
        loop's next save wrote "running" back and the next boot resumed."""
        s = fc.init_state("camp")
        s["session_id"] = "sid"
        with mock.patch.object(fc, "wait_for_stop", lambda *a: "halted"), \
             mock.patch.object(fc, "load_state", lambda n: {"status": "halted",
                                                            "halt_reason": "halted by user"}), \
             mock.patch.object(fc, "session", lambda *a, **k: (0, "")):
            self.assertEqual(fc.supervise(s, dict(fc.DEFAULTS), "sid", 10 ** 9), "halted")
        self.assertEqual((s["status"], s["halt_reason"]), ("halted", "halted by user"))

    def test_a_skip_of_a_later_item_does_not_wake_the_wait(self):
        s = fc.init_state("camp")
        s["current_item"] = "a-1"
        fc.req.append(self.state_dir / "camp.requests.json", "skip", "b-1")
        d = dict(fc.DEFAULTS, stop_check_seconds=0.01)
        with mock.patch.object(fc, "STATE_DIR", self.state_dir), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "brake_held", lambda n: None):
            self.assertIsNone(fc.wait_for_stop(s, d, 0.1))
            # ... while a skip of the running item does
            fc.req.append(self.state_dir / "camp.requests.json", "skip", "a-1")
            self.assertEqual(fc.wait_for_stop(s, d, 30), "request")

    def test_a_request_wakes_the_wait_within_a_stop_check(self):
        s = fc.init_state("camp")
        fc.req.append(self.state_dir / "camp.requests.json", "next")
        d = dict(fc.DEFAULTS, stop_check_seconds=0.01)
        with mock.patch.object(fc, "STATE_DIR", self.state_dir), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "brake_held", lambda n: None):
            t0 = time.time()
            self.assertEqual(fc.wait_for_stop(s, d, 30), "request")
        self.assertLess(time.time() - t0, 1)

    def test_cmd_request_validates_the_item_and_queues(self):
        d = dict(fc.DEFAULTS, items=[{"config": "/a.cfg", "max_hours": 1 / 3600}], name="camp")
        with mock.patch.object(fc, "STATE_DIR", self.state_dir), \
             mock.patch.object(fc, "load_def", lambda n: d), \
             contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                fc.cmd_request("camp", "skip", "nope")
            fc.cmd_request("camp", "skip", "a-1")
            fc.cmd_request("camp", "next")
        pend = fc.req.pending(self.state_dir / "camp.requests.json")
        self.assertEqual([(r["verb"], r["item"]) for r in pend], [("skip", "a-1"), ("next", None)])

    def test_status_shows_pending_requests_and_the_item(self):
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "workdir": str(self.dir)})
        s = fc.init_state("camp")
        s.update(current_config=str(cfg), items={"target-1": {"config": str(cfg), "status": "running"}},
                 item_order=["target-1"])
        fc.req.append(self.state_dir / "camp.requests.json", "next")
        with mock.patch.object(fc, "STATE_DIR", self.state_dir), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "load_def", lambda n: dict(fc.DEFAULTS, items=[
                 {"config": str(cfg), "max_hours": 1}], name=n)), \
             mock.patch.object(fc, "inspect", lambda sid: {"found": False}), \
             mock.patch.object(fc, "free_gb", lambda: 100.0), \
             mock.patch.object(fc, "style", type(fc.style)(False)):
            lines, _ = fc.status_lines("camp")
        rows = {ln.split(":")[0].strip(): ln.split(": ", 1)[1] for ln in lines if ": " in ln}
        self.assertEqual(rows["requests"], "next  (applied at the runner's next poll)")
        self.assertEqual(rows["item"], "target-1  (running)")


class MigrateTest(unittest.TestCase):
    """Finished legacy campaigns move into the folder layout; the ledger moves
    up; nothing a campaign produced moves."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "campaigns" / ".state").mkdir(parents=True)
        (self.root / "campaigns" / "bugs" / "BUG-0001" / "reports").mkdir(parents=True)
        (self.root / "campaigns" / "bugs" / "registry.json").write_text("{}")
        (self.root / "config").mkdir()
        self.cfg = self.root / "config" / "X_v.cfg"
        self.cfg.write_text(json.dumps({"enable_syscalls": ["a"], "disable_syscalls": ["b"]}))
        (self.root / "campaigns" / "old.json").write_text(json.dumps(
            {"configs": ["config/X_v.cfg"], "budget_hours": 2, "max_crashes": 5}))
        (self.root / "campaigns" / ".state" / "old.json").write_text(json.dumps(
            {"name": "old", "status": "done", "cursor": 1}))
        (self.root / "campaigns" / ".state" / "old.coordinator.log").write_text("x\n")
        (self.root / "campaigns" / "live.json").write_text(json.dumps({"configs": ["config/X_v.cfg"]}))
        (self.root / "campaigns" / ".state" / "live.json").write_text(json.dumps(
            {"name": "live", "status": "running"}))
        self._patches = [mock.patch.object(fc, "REPO_ROOT", self.root),
                         mock.patch.object(fc, "CAMPAIGN_DIR", self.root / "campaigns"),
                         mock.patch.object(fc, "STATE_DIR", self.root / "campaigns" / ".state"),
                         mock.patch.object(fc, "running_processes", lambda p: []),
                         mock.patch.object(fc, "log", lambda m: None)]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        self._tmp.cleanup()

    def test_finished_campaigns_and_the_ledger_move_running_ones_stay(self):
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_migrate()
        cdir = self.root / "campaigns" / "old"
        plan = json.loads((cdir / "campaign.json").read_text())
        self.assertTrue(plan["legacy"])
        self.assertEqual([it["config"] for it in plan["items"]], ["config/X_v.cfg"])
        self.assertEqual(plan["limits"], {"max_crashes": 5})
        self.assertEqual(json.loads((cdir / "state.json").read_text())["status"], "done")
        self.assertTrue((cdir / "coordinator.log").exists())
        self.assertTrue((cdir / "legacy-def.json").exists())
        self.assertFalse((self.root / "campaigns" / "old.json").exists())
        self.assertTrue((self.root / "bugs" / "BUG-0001" / "reports").is_dir())
        self.assertFalse((self.root / "campaigns" / "bugs").exists())
        # the running one is left exactly where it was
        self.assertTrue((self.root / "campaigns" / "live.json").exists())
        self.assertFalse((self.root / "campaigns" / "live").exists())
        # a migrated campaign loads as read-only
        self.assertEqual(fc.load_def("old")["layout"], "legacy")
        self.assertEqual(json.loads(self.cfg.read_text())["disable_syscalls"], ["b"])   # untouched

    def test_strip_is_opt_in_and_dry_run_moves_nothing(self):
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_migrate(dry_run=True)
        self.assertTrue((self.root / "campaigns" / "old.json").exists())
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_migrate(strip_disable_syscalls=True)
        self.assertEqual(json.loads(self.cfg.read_text())["disable_syscalls"], [])

    def test_refuses_while_a_driver_runs(self):
        with mock.patch.object(fc, "running_processes", lambda p: [(1, "fuzz-campaign.py run x")]), \
             self.assertRaises(SystemExit):
            fc.cmd_migrate()


class StuckExecBetweenPollsTest(unittest.TestCase):
    """A wedged exec used to be seen only at a manager poll (10 min), so on a VM
    one sat 16 minutes before the 600 s limit fired. The ps check now runs
    every stuck_check_seconds while fuzzing, without waiting for the poll."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_stuck_exec_is_a_hang_before_the_next_poll(self):
        s = fc.init_state("camp")
        s.update({"session_id": "sid", "current_config": "/x.cfg"})
        d = dict(fc.DEFAULTS, hang_after_seconds=10 ** 6, poll_seconds=10 ** 6,
                 stuck_check_seconds=0.01, stop_check_seconds=0.01,
                 startup_poll_seconds=0.01, name="camp")
        info = {"found": True, "pid_alive": True, "exec_total": 100,
                "run_started_epoch": time.time(), "fuzz_started_epoch": time.time()}
        calls = {"inspect": 0, "ps": 0}

        def fake_inspect(sid):
            calls["inspect"] += 1
            return info

        def fake_stuck(dd, sid=None):
            calls["ps"] += 1
            return 130 if calls["ps"] >= 3 else None

        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "inspect", fake_inspect), \
             mock.patch.object(fc, "breaker", lambda *a: None), \
             mock.patch.object(fc, "quarantine_rotate_due", lambda st: False), \
             mock.patch.object(fc, "stuck_executor_seconds", fake_stuck), \
             mock.patch.object(fc, "session", lambda *a, **k: (0, "")):
            self.assertEqual(fc.supervise(s, d, "sid", budget=10 ** 9), "hang")
        self.assertEqual(calls["inspect"], 1)   # caught between polls, not at one

    def test_defaults_catch_a_wedge_within_six_minutes(self):
        self.assertLessEqual(fc.DEFAULTS["exec_stuck_seconds"]
                             + fc.DEFAULTS["stuck_check_seconds"], 360)


class HangTriageTest(unittest.TestCase):
    """A program that wedged the executor during fuzzing is minimized by a hang
    triage (triage.py --target-hang) over the ring up to it, and only the
    call(s) the hang needs are benched; the whole program is the fallback."""

    PROG = ("syz_IOConnectCallMethod$Foo_1(0x0)\n"
            "syz_IOConnectCallMethod$Foo_9(0x0)\n"
            "syz_IOConnectCallMethod$Foo_1(0x0)\n")

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": ["a"]})
        ring = self.dir / "workdir" / "ring_buffer"
        ring.mkdir(parents=True)
        # Slots 40 and 41 ran before the hung program (42); 43 was queued behind it.
        for slot, (n, body) in enumerate([(40, "a()\n"), (41, "b()\n"), (42, self.PROG),
                                          (43, "queued()\n")]):
            (ring / ("slot_%04d.syz" % slot)).write_text("id=%d\n%s" % (n, body))
        (ring / "executing").write_text("id=42\n")
        self.info = {"workdir": str(self.dir / "workdir")}
        self.s = fc.init_state("camp")
        self.s.update(status="running", phase="fuzzing", current_config=str(self.cfg),
                      current_item="i1", incidents=[{"kind": "hang"}])
        self.d = dict(fc.DEFAULTS)
        self.calls = []
        for p in (mock.patch.object(fc, "STATE_DIR", self.dir / "state"),
                  mock.patch.object(fc, "BUGS_DIR", self.dir / "bugs"),
                  mock.patch.object(fc, "save_state", lambda st: None),
                  mock.patch.object(fc, "triage",
                                    lambda *a, **k: self.calls.append(a) or (0, ""))):
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self._tmp.cleanup()

    def disabled(self):
        return json.loads(self.cfg.read_text()).get("disable_syscalls", [])

    def catalog(self):
        return fc.load_qstate(str(self.cfg))["catalog"]

    def hang(self, selectors=("syz_IOConnectCallMethod$Foo_1", "syz_IOConnectCallMethod$Foo_9")):
        with mock.patch.object(fc, "culprit_sequence", lambda c: list(selectors)):
            return fc.handle_hang_outcome(self.s, self.d, self.info)

    def test_a_hang_starts_a_hang_triage_on_the_ring_up_to_the_hung_program(self):
        self.assertTrue(self.hang())
        args = self.calls[0]
        self.assertEqual(args[0], "new")
        self.assertIn("--target-hang", args)
        self.assertNotIn("--target-sig", args)
        ring = Path(args[args.index("--ring") + 1])
        # Every slot that ran up to the hang, with the marker; not the queued one.
        self.assertEqual(sorted(p.name for p in ring.iterdir()),
                         ["executing", "slot_0000.syz", "slot_0001.syz", "slot_0002.syz"])
        self.assertEqual((ring / "slot_0002.syz").read_text(), "id=42\n" + self.PROG)
        self.assertEqual((ring / "executing").read_text(), "id=42\n")
        self.assertNotIn("--result-cache", args)
        key = self.s["triage_bug_sig"]
        import hashlib
        self.assertEqual(key, "hang:" + hashlib.sha1(self.PROG.encode()).hexdigest()[:12])
        self.assertEqual((self.s["phase"], self.s["triage_hang"]), ("triaging", True))
        self.assertEqual(self.s["hang_triaged"], [key])
        self.assertEqual(self.s["hang_triages"], {"i1": 1})
        self.assertEqual(self.s["incidents"][-1]["decision"], "triaging %s" % key)
        self.assertEqual(self.disabled(), [])          # nothing benched yet

    def test_without_a_readable_ring_the_triage_gets_the_hung_program_alone(self):
        prog = self.dir / "hung.syz"
        prog.write_text(self.PROG)
        ring = fc.stage_hang_ring(self.s, "hang:x", None, prog)
        self.assertEqual(sorted(p.name for p in ring.iterdir()), ["executing", "slot_0000.syz"])
        self.assertEqual((ring / "slot_0000.syz").read_text(), "id=0\n" + self.PROG)
        self.assertEqual((ring / "executing").read_text(), "id=0\n")

    def test_a_hang_triage_has_room_for_its_reboot_budget(self):
        self.assertTrue(self.hang())
        self.s["triage_boots"] = self.d["triage_max_boots"] + 5
        with mock.patch.object(fc, "triage_state", lambda job: {"stage": "HANG_RING"}), \
             mock.patch.object(fc, "route_triage_panics", lambda *a, **k: None), \
             mock.patch.object(fc, "wait_for_stop", lambda *a, **k: None):
            fc.advance_triage(self.s, self.d)
        self.assertNotEqual(self.s["status"], "halted")
        self.assertEqual(self.s["phase"], "triaging")

    def test_a_crash_triage_is_not_a_hang_one(self):
        ring = self.dir / "workdir" / "ring_buffer"
        self.assertTrue(fc.begin_triage(self.s, self.d, "SIG1", ring=ring))
        self.assertIn("--target-sig", self.calls[0])
        self.assertNotIn("--target-hang", self.calls[0])
        self.assertNotIn("--merge-pipeline", self.calls[0])     # CRASH_RING by default
        self.assertIs(self.s["triage_hang"], False)

    def test_the_merge_pipeline_is_asked_for_only_by_the_campaign(self):
        ring = self.dir / "workdir" / "ring_buffer"
        self.d["triage"] = {"merge_pipeline": True}
        self.assertTrue(fc.begin_triage(self.s, self.d, "SIG1", ring=ring))
        self.assertIn("--merge-pipeline", self.calls[-1])
        self.assertTrue(fc.begin_triage(self.s, self.d, "hang:x", ring=ring, hang=True))
        self.assertNotIn("--merge-pipeline", self.calls[-1])    # never for a hang

    def fallback(self, why):
        self.assertFalse(self.hang(), why)
        self.assertEqual(self.s["phase"], "fuzzing")
        self.assertEqual(self.calls, [])
        # no verified culprit: nothing benched
        self.assertEqual(self.s["incidents"][-1]["decision"], "not benched")
        self.assertEqual(self.disabled(), [])
        self.assertEqual(self.catalog(), {})
        # bench_hung_programs restores the stopgap: the whole program as an
        # UNVERIFIED lead -> a SOFT group
        self.d["bench_hung_programs"] = True
        self.s["incidents"].append({"kind": "hang"})
        self.assertFalse(self.hang(), why)
        key = self.s["incidents"][-1]["decision"].split()[-1]
        rec = self.catalog()[key]
        self.assertEqual(rec["disposition"], fc.qm.ROTATING)
        self.assertFalse(rec["leads"][0]["verified"])

    def test_the_same_program_is_never_triaged_twice(self):
        self.s["hang_triaged"] = [fc.hung_program(self.s, self.info)[0]]
        self.fallback("a second triage of the same hang")

    def test_a_verified_triage_does_not_use_up_the_cap(self):
        culprit = self.dir / "final_culprit.syz"
        culprit.write_text("syz_IOConnectCallMethod$Foo_9(0x0)\n")
        self.finish({"stage": "DONE", "final_culprit": str(culprit)},
                    ["syz_IOConnectCallMethod$Foo_9"])
        self.assertEqual(self.s["hang_triages"], {"i1": 0})

    def test_an_unverified_triage_uses_up_the_cap(self):
        self.finish({"stage": "STUCK", "stuck_kind": "no-repro"},
                    ["syz_IOConnectCallMethod$Foo_9"])
        self.assertEqual(self.s["hang_triages"], {"i1": 1})

    def test_the_per_item_cap_falls_back_to_benching_the_program(self):
        self.s["hang_triages"] = {"i1": self.d["max_hang_triages"]}
        self.fallback("a triage past max_hang_triages")

    def test_hang_triage_can_be_turned_off(self):
        self.d["max_hang_triages"] = 0
        self.fallback("a triage with max_hang_triages 0")

    def test_a_triage_that_cannot_start_falls_back(self):
        with mock.patch.object(fc, "triage", lambda *a, **k: (1, "boom")):
            self.assertFalse(self.hang())
            self.assertEqual(self.s["incidents"][-1]["decision"], "not benched")
            self.d["bench_hung_programs"] = True
            self.s["incidents"].append({"kind": "hang"})
            self.assertFalse(self.hang())
        self.assertIn("benched lead", self.s["incidents"][-1]["decision"])

    def finish(self, st, selectors):
        self.assertTrue(self.hang())
        key = self.s["triage_bug_sig"]
        with mock.patch.object(fc, "triage_state", lambda job: st), \
             mock.patch.object(fc, "route_triage_panics", lambda *a, **k: None), \
             mock.patch.object(fc, "attribute_bug",
                               lambda *a, **k: self.fail("a hang went to the bug inventory")), \
             mock.patch.object(fc, "culprit_sequence", lambda c: list(selectors)):
            fc.advance_triage(self.s, self.d)
        self.assertEqual(self.s["phase"], "fuzzing")
        self.assertIs(self.s["triage_hang"], False)
        self.assertEqual(self.s["exhausted_sigs"], [])     # a hang key is never "exhausted"
        self.assertNotIn(key, self.s["suppressed_sigs"])
        return key

    def test_a_verified_single_call_culprit_is_disabled_outright(self):
        culprit = self.dir / "final_culprit.syz"
        culprit.write_text("syz_IOConnectCallMethod$Foo_9(0x0)\n")
        key = self.finish({"stage": "DONE", "final_culprit": str(culprit)},
                          ["syz_IOConnectCallMethod$Foo_9"])
        self.assertEqual(self.disabled(), ["syz_IOConnectCallMethod$Foo_9"])
        rec = self.catalog()[key]
        self.assertEqual((rec["category"], rec["disposition"]), (fc.qm.HARD, fc.qm.DISABLED))
        self.assertTrue(rec["leads"][-1]["verified"])
        self.assertEqual(rec["culprit"], str(culprit))
        self.assertEqual(rec["culprit_selectors"], ["syz_IOConnectCallMethod$Foo_9"])

    def test_a_verified_culprit_benches_only_its_last_call(self):
        culprit = self.dir / "final_culprit.syz"
        culprit.write_text("syz_IOServiceOpen(&AUTO='x\\x00', 0x0, &AUTO=<r0=>0x0)\n"
                           "syz_IOConnectCallMethod$Foo_0(r0)\n"
                           "r1 = syz_IOConnectCallMethod$Foo_9(r0)\n"
                           "syz_IOServiceClose(r0)\n")
        # culprit_sequence would name both selectors; only the last call is benched.
        key = self.finish({"stage": "DONE", "final_culprit": str(culprit)},
                          ["syz_IOConnectCallMethod$Foo_0", "syz_IOConnectCallMethod$Foo_9"])
        self.assertEqual(self.disabled(), ["syz_IOConnectCallMethod$Foo_9"])
        rec = self.catalog()[key]
        self.assertEqual((rec["category"], rec["disposition"]), (fc.qm.HARD, fc.qm.DISABLED))
        self.assertTrue(rec["leads"][-1]["verified"])

    def test_the_recorded_bench_call_wins_and_async_calls_warn(self):
        culprit = self.dir / "final_culprit.syz"
        culprit.write_text("syz_IOConnectCallMethod$Foo_1(0x0) (async)\n"
                           "syz_IOConnectCallMethod$Foo_9(0x0)\n")
        logged = []
        with mock.patch.object(fc, "log", lambda m: logged.append(m)):
            self.finish({"stage": "DONE", "final_culprit": str(culprit),
                         "bench_call": "syz_IOConnectCallMethod$Foo_9",
                         "async_calls": ["syz_IOConnectCallMethod$Foo_1 #0"]}, ["unused"])
        self.assertEqual(self.disabled(), ["syz_IOConnectCallMethod$Foo_9"])
        self.assertTrue(any("WARNING" in m and "Foo_1 #0" in m for m in logged), logged)
        self.assertEqual(fc.last_hang_call(culprit),
                         ("syz_IOConnectCallMethod$Foo_9", ["syz_IOConnectCallMethod$Foo_1 #0"]))

    def test_a_culprit_ending_on_a_props_call_benches_it(self):
        # The setProperties channel on a connection is benchable like a method:
        # when it is the culprit's last call, it is the one to go.
        culprit = self.dir / "final_culprit.syz"
        culprit.write_text("r0 = syz_IOServiceOpen$Foo(0x0)\n"
                           "syz_IOConnectCallMethod$Foo_1(r0)\n"
                           "syz_IOConnectSetCFProperties$Foo(r0, &AUTO, 0x10)\n"
                           "syz_IOServiceClose(r0)\n")
        self.assertEqual(fc.last_hang_call(culprit), ("syz_IOConnectSetCFProperties$Foo", []))
        calls, selectors, _ = fc.knownhangs.parse_calls(culprit.read_text())
        self.assertEqual(selectors, ["syz_IOConnectCallMethod$Foo_1", "syz_IOConnectSetCFProperties$Foo"])

    def test_each_verified_culprit_benches_its_own_last_call(self):
        # A second hang in the same driver: its culprit's last call is the next
        # one to go, under its own key; nothing stops the escalation.
        for n, sel in ((1, "Foo_9"), (2, "Foo_4")):
            culprit = self.dir / ("c%d.syz" % n)
            culprit.write_text("syz_IOConnectCallMethod$Foo_0(0x0)\n"
                               "syz_IOConnectCallMethod$%s(0x0)\n" % sel)
            self.assertTrue(fc.bench_hang_culprit(self.s, str(self.cfg), "hang:k%d" % n,
                                                  str(culprit), "test"))
        self.assertEqual(sorted(self.disabled()),
                         ["syz_IOConnectCallMethod$Foo_4", "syz_IOConnectCallMethod$Foo_9"])

    def test_a_repeated_selector_culprit_is_still_disabled(self):
        # on_crash would TOLERATE one selector called twice (REPETITION); a hang
        # costs a reboot every time, so it is disabled like a single call.
        culprit = self.dir / "final_culprit.syz"
        culprit.write_text("x\n")
        self.finish({"stage": "DONE", "final_culprit": str(culprit)},
                    ["syz_IOConnectCallMethod$Foo_9"] * 2)
        self.assertEqual(self.disabled(), ["syz_IOConnectCallMethod$Foo_9"])

    def test_an_unverified_end_benches_nothing_by_default(self):
        small = self.dir / "small.syz"
        small.write_text("syz_IOConnectCallMethod$Foo_9(0x0)\n")
        for st in ({"stage": "STUCK", "stuck_kind": "no-repro"},
                   {"stage": "STUCK", "stuck_kind": "unverified", "conn_culprit": str(small)},
                   {"stage": "STUCK", "stuck_kind": "hang-budget", "hang_culprit": str(small)}):
            self.s["hang_triaged"], self.s["hang_triages"] = [], {}
            self.s["incidents"].append({"kind": "hang"})
            self.finish(st, ["syz_IOConnectCallMethod$Foo_9"])
            self.assertEqual(self.disabled(), [], st["stuck_kind"])
            self.assertEqual(self.catalog(), {}, st["stuck_kind"])

    def test_nothing_hanging_benches_the_whole_program(self):
        self.d["bench_hung_programs"] = True
        key = self.finish({"stage": "STUCK", "stuck_kind": "no-repro"},
                          ["syz_IOConnectCallMethod$Foo_1", "syz_IOConnectCallMethod$Foo_9"])
        rec = self.catalog()[key]
        self.assertEqual(rec["disposition"], fc.qm.ROTATING)
        self.assertFalse(rec["leads"][-1]["verified"])
        self.assertEqual(Path(rec["leads"][-1]["source"]).read_text(), self.PROG)

    def test_a_spent_reboot_budget_benches_the_smallest_hang_as_a_lead(self):
        self.d["bench_hung_programs"] = True
        small = self.dir / "small.syz"
        small.write_text("syz_IOConnectCallMethod$Foo_9(0x0)\n")
        key = self.finish({"stage": "STUCK", "stuck_kind": "hang-budget",
                           "hang_culprit": str(small)}, ["syz_IOConnectCallMethod$Foo_9"])
        rec = self.catalog()[key]
        self.assertEqual(self.disabled(), ["syz_IOConnectCallMethod$Foo_9"])
        self.assertEqual(rec["leads"][-1]["source"], str(small))
        self.assertFalse(rec["leads"][-1]["verified"])

    def test_panics_during_a_hang_triage_are_all_other_bugs(self):
        routed = []
        st = {"target_hang": True, "target_signature": None,
              "incidents": [{"report": "x.panic", "signature": "BEEF"}]}
        panics = self.dir / "panics"
        panics.mkdir()
        (panics / "x.panic").write_text("x")
        with mock.patch.object(fc, "PANIC_DIRS", [panics]), \
             mock.patch.object(fc, "route_bug_registry",
                               lambda p, *a, **kw: routed.append(kw.get("origin"))):
            fc.route_triage_panics(self.s, st, "camp_t1")
        self.assertEqual(routed, ["fuzz-during-triage"])


class KnownHangsTest(unittest.TestCase):
    """Verified hang culprits go to <tree>/bugs/known_hangs.json and are benched
    at every later item start that enables their last call."""

    CULPRIT = ("syz_IOServiceOpen(&AUTO='x\\x00', 0x0, &AUTO=<r0=>0x0)\n"
               "syz_IOConnectCallMethod$Foo_0(r0)\n"
               "syz_IOConnectCallMethod$Foo_9(r0)\n")

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.bugs = self.dir / "bugs"
        self.culprit = self.dir / "final_culprit.syz"
        self.culprit.write_text(self.CULPRIT)
        self.s = fc.init_state("camp")
        self.s.update(current_item="i1", phase="fuzzing")
        for p in (mock.patch.object(fc, "BUGS_DIR", self.bugs),
                  mock.patch.object(fc, "STATE_DIR", self.dir / "state"),
                  mock.patch.object(fc, "save_state", lambda st: None),
                  mock.patch.object(fc, "target_of", lambda s: {"kext": "IOSurface"})):
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self._tmp.cleanup()

    def st(self, **kw):
        st = {"stage": "DONE", "final_culprit": str(self.culprit),
              "bench_call": "syz_IOConnectCallMethod$Foo_9", "async_calls": [],
              "verified_at": 1000.0, "verified_boot": 900.0}
        st.update(kw)
        return st

    def hangs(self):
        return fc.knownhangs.load(self.bugs / "known_hangs.json")["hangs"]

    def test_a_verified_hang_triage_appends_an_entry(self):
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": ["a"]})
        self.s.update(current_config=str(cfg), triage_bug_sig="hang:abc",
                      triage_hang_program=str(self.culprit))
        with mock.patch.object(fc, "culprit_sequence", lambda c: ["unused"]):
            fc.finish_hang_triage(self.s, dict(fc.DEFAULTS), self.st(), "camp/t3", str(cfg))
        (e,) = self.hangs().values()
        self.assertEqual(e["bench_call"], "syz_IOConnectCallMethod$Foo_9")
        self.assertEqual(e["kext"], "IOSurface")
        self.assertEqual(e["calls"], ["syz_IOServiceOpen", "syz_IOConnectCallMethod$Foo_0",
                                      "syz_IOConnectCallMethod$Foo_9"])
        self.assertEqual(e["selectors"], ["syz_IOConnectCallMethod$Foo_0",
                                          "syz_IOConnectCallMethod$Foo_9"])
        self.assertEqual((e["verified_at"], e["verified_boot"], e["async"]), (1000.0, 900.0, False))
        self.assertEqual(e["sources"][0]["campaign"], "camp")
        self.assertEqual(e["sources"][0]["job"], "camp/t3")
        self.assertEqual(Path(e["program"]).read_text(), self.CULPRIT)   # a copy, kept
        self.assertEqual(Path(e["program"]).parent, self.bugs / "known_hangs")

    def test_an_unverified_end_records_nothing(self):
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": ["a"]})
        self.s.update(current_config=str(cfg), triage_bug_sig="hang:abc")
        with mock.patch.object(fc, "culprit_sequence", lambda c: ["syz_IOConnectCallMethod$Foo_9"]):
            fc.finish_hang_triage(self.s, dict(fc.DEFAULTS),
                                  {"stage": "STUCK", "stuck_kind": "unverified",
                                   "conn_culprit": str(self.culprit)}, "t", str(cfg))
        self.assertFalse((self.bugs / "known_hangs.json").exists())

    def test_the_same_culprit_is_deduplicated(self):
        fc.record_known_hang(self.s, self.st(), "a/t1", str(self.culprit))
        self.s["name"] = "camp2"
        fc.record_known_hang(self.s, self.st(verified_at=2000.0), "b/t2", str(self.culprit))
        (e,) = self.hangs().values()
        self.assertEqual(e["count"], 2)
        self.assertEqual([x["campaign"] for x in e["sources"]], ["camp", "camp2"])
        self.assertEqual(e["verified_at"], 2000.0)
        # Same last call, different sequence: a different culprit.
        other = self.dir / "other.syz"
        other.write_text("syz_IOConnectCallMethod$Foo_9(0x0)\n")
        fc.record_known_hang(self.s, self.st(bench_call=None), "c/t1", str(other))
        self.assertEqual(len(self.hangs()), 2)

    def start(self, enable, d=None, disable=()):
        cfg = write_cfg(self.dir, {"target": "darwin/arm64", "enable_syscalls": list(enable),
                                   "disable_syscalls": list(disable)})
        logged = []
        with mock.patch.object(fc, "log", lambda m: logged.append(m)):
            ids = fc.apply_known_hangs(self.s, d if d is not None else {"defaults": {}}, str(cfg))
        return cfg, ids, logged

    def test_known_hangs_are_benched_at_item_start_when_enabled(self):
        hid = fc.record_known_hang(self.s, self.st(), "a/t1", str(self.culprit))
        cfg, ids, logged = self.start(["syz_IOConnectCallMethod$Foo_*"])
        self.assertEqual(ids, [hid])
        qs = fc.load_qstate(str(cfg))
        rec = qs["catalog"][fc.known_hang_key(hid)]
        self.assertEqual((rec["category"], rec["disposition"]), (fc.qm.HARD, fc.qm.DISABLED))
        self.assertTrue(rec["leads"][-1]["verified"])
        self.assertEqual(rec["known_hang"]["id"], hid)
        self.assertEqual(fc.qm.disabled_set(qs), ["syz_IOConnectCallMethod$Foo_9"])
        self.assertTrue(any("known hang %s" % hid in m and "Foo_9" in m for m in logged), logged)
        self.assertIn(fc.known_hang_key(hid), "\n".join(fc.quarantine_lines(str(cfg), qs)))
        # A later start of the same config adds nothing and says nothing.
        _, ids, logged = self.start(["syz_IOConnectCallMethod$Foo_*"])
        self.assertEqual((ids, logged), ([], []))

    def test_a_known_hang_whose_call_is_not_enabled_is_left_alone(self):
        fc.record_known_hang(self.s, self.st(), "a/t1", str(self.culprit))
        cfg, ids, _ = self.start(["syz_IOConnectCallMethod$Bar_*"])
        self.assertEqual(ids, [])
        self.assertEqual(fc.load_qstate(str(cfg))["catalog"], {})
        _, ids, _ = self.start(["syz_IOConnectCallMethod$Foo_*"],
                               disable=["syz_IOConnectCallMethod$Foo_9"])
        self.assertEqual(ids, [])

    def test_reuse_known_hangs_false_opts_out(self):
        fc.record_known_hang(self.s, self.st(), "a/t1", str(self.culprit))
        cfg, ids, _ = self.start(["syz_IOConnectCallMethod$Foo_*"],
                                 d={"defaults": {"reuse_known_hangs": False}})
        self.assertEqual(ids, [])
        self.assertEqual(fc.load_qstate(str(cfg))["catalog"], {})

    def test_the_plan_default_is_on(self):
        self.assertIs(fc.planlib.DEFAULTS["reuse_known_hangs"], True)


class HungProgramTest(unittest.TestCase):
    """A hang names its program through ring_buffer/executing: the runner sends
    programs ahead, so the newest slot is usually not the one that hung."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        ring = self.dir / "ring_buffer"
        ring.mkdir()
        for slot, (n, body) in enumerate([(41, "a()\n"), (42, "hung()\n"), (43, "queued()\n")]):
            (ring / ("slot_%04d.syz" % slot)).write_text("id=%d\n%s" % (n, body))
        self.ring = ring

    def tearDown(self):
        self._tmp.cleanup()

    def test_the_executing_id_wins_over_the_newest_slot(self):
        (self.ring / "executing").write_text("id=42\n")
        out = fc.hung_ring_program(self.dir, self.dir / "out" / "h.syz")
        self.assertEqual(Path(out).read_text(), "hung()\n")

    def test_no_marker_names_nothing(self):
        self.assertIsNone(fc.hung_ring_program(self.dir, self.dir / "h.syz"))

    def test_a_marker_whose_slot_was_overwritten_names_nothing(self):
        (self.ring / "executing").write_text("id=7\n")
        self.assertIsNone(fc.hung_ring_program(self.dir, self.dir / "h.syz"))

    def test_bench_uses_the_hung_program_under_a_hash_key(self):
        (self.ring / "executing").write_text("id=42\n")
        s = fc.init_state("camp")
        s.update({"current_config": str(self.dir / "x.cfg"),
                  "incidents": [{"kind": "hang"}]})
        seen = {}

        def fake_bench(st, cfg, key, program, why):
            seen.update(cfg=cfg, key=key, text=Path(program).read_text())
            return True

        with mock.patch.object(fc, "effective_item_dir", lambda cfg: self.dir / "item"), \
             mock.patch.object(fc, "bench_lead_program", fake_bench):
            key = fc.bench_hung_program(s, dict(fc.DEFAULTS), {"workdir": str(self.dir)})
        self.assertTrue(key.startswith("hang:"))
        self.assertEqual(seen["key"], key)
        self.assertEqual(seen["text"], "hung()\n")

    def test_nothing_is_benched_without_a_named_program(self):
        s = fc.init_state("camp")
        s.update({"current_config": str(self.dir / "x.cfg")})
        with mock.patch.object(fc, "effective_item_dir", lambda cfg: self.dir / "item"), \
             mock.patch.object(fc, "bench_lead_program",
                               lambda *a: self.fail("benched with no program")):
            self.assertIsNone(fc.bench_hung_program(s, dict(fc.DEFAULTS), {"workdir": str(self.dir)}))


class HangDetectionDefaultsTest(unittest.TestCase):
    """Detection settings chosen from 190 runs on 2026-11-23: the longest healthy
    exec_total stall was 107 s, and a poll costs ~0.1 s on a VM."""

    def test_defaults(self):
        self.assertEqual(fc.DEFAULTS["poll_seconds"], 60)
        self.assertEqual(fc.DEFAULTS["hang_after_seconds"], 300)
        self.assertEqual(fc.DEFAULTS["exec_stuck_seconds"], 300)
        self.assertEqual(fc.DEFAULTS["results_commit_seconds"], 600)

    def test_counter_detects_within_hang_after_plus_two_polls(self):
        d = fc.DEFAULTS
        self.assertLessEqual(d["hang_after_seconds"] + 2 * d["poll_seconds"], 7 * 60)


class ResultsCommitThrottleTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _commits(self, every):
        s = fc.init_state("camp")
        s.update({"session_id": "sid", "current_config": "/x.cfg"})
        d = dict(fc.DEFAULTS, hang_after_seconds=0, poll_seconds=0,
                 stop_check_seconds=0.01, results_commit_seconds=every, name="camp")
        base = {"found": True, "pid_alive": True, "run_started_epoch": time.time()}
        seq = [dict(base, exec_total=n) for n in (100, 200, 300, 300)]
        calls = []
        with mock.patch.object(fc, "STATE_DIR", self.dir), \
             mock.patch.object(fc, "load_state", lambda n: s), \
             mock.patch.object(fc, "save_state", lambda st: None), \
             mock.patch.object(fc, "brake_held", lambda n: None), \
             mock.patch.object(fc, "inspect",
                               lambda sid: seq.pop(0) if len(seq) > 1 else seq[0]), \
             mock.patch.object(fc, "breaker", lambda *a: None), \
             mock.patch.object(fc, "quarantine_rotate_due", lambda st: False), \
             mock.patch.object(fc, "stuck_executor_seconds", lambda dd, sid=None: None), \
             mock.patch.object(fc, "results_commit", lambda *a, **k: calls.append(a[2])), \
             mock.patch.object(fc, "session", lambda *a, **k: (0, "")):
            self.assertEqual(fc.supervise(s, d, "sid", budget=10 ** 9), "hang")
        return calls

    def test_every_poll_when_the_interval_is_zero(self):
        self.assertEqual(self._commits(0), ["corpus"] * 3)

    def test_not_before_the_interval(self):
        """The (re)start already committed, so a run shorter than the interval
        adds no corpus commit of its own."""
        self.assertEqual(self._commits(10 ** 6), [])


class CrashProbationTest(unittest.TestCase):
    """Crash benches are lifted after a coverage stall (quarantine PROBATION)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.work = self.dir / "work"
        (self.work / "results").mkdir(parents=True)
        self.cfg = str(write_cfg(self.dir, {"target": "darwin/arm64", "workdir": str(self.work),
                                            "enable_syscalls": ["C", "H", "D"]}))
        self.lines = []
        self.patches = [mock.patch.object(fc, "STATE_DIR", self.dir / "state"),
                        mock.patch.object(fc, "log", self.lines.append)]
        for p in self.patches:
            p.start()
        fc._COVER_TIMES_MEMO.clear()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self._tmp.cleanup()

    def bench(self, sig, sel, at=None):
        qs = fc.load_qstate(self.cfg)
        fc.qm.bench_lead(qs, sig, [sel], "p.syz", verified=True, now=at)
        fc.save_qstate(self.cfg, qs)

    def write_cover(self, t):
        (self.work / "results" / "cover-1.log").write_text("0x1 %d\n0x2 %d\n" % (t - 600, t - 600))
        (self.work / "cover.log").write_text("0x1 %d\n0x3 %d\n" % (t, t))

    def disabled(self):
        return json.loads(Path(self.cfg).read_text()).get("disable_syscalls", [])

    def test_unbench_applies_config_and_logs(self):
        t = int(time.time()) - 7200
        self.write_cover(t)
        self.bench("sigC", "C", at=timefmt_iso(t - 3600))
        self.bench("hang:t1", "H", at=timefmt_iso(t - 3600))
        fc.apply_disabled(self.cfg, fc.load_qstate(self.cfg))
        self.assertEqual(self.disabled(), ["C", "H"])
        self.assertEqual(fc.cover_increase_times(self.work), [t - 600, t])
        self.assertTrue(fc.quarantine_probation_due({"current_config": self.cfg}, {}))
        self.assertEqual(self.disabled(), ["H"])                 # the hang stays
        rec = fc.load_qstate(self.cfg)["catalog"]["sigC"]
        self.assertEqual((rec["disposition"], rec["windows"]), (fc.qm.PROBATION, 1))
        msg = [x for x in self.lines if x.startswith("probation: unbenched C for sigC")]
        self.assertTrue(msg and "gap 0:10" in msg[0] and "window 1" in msg[0], self.lines)
        # nothing left to lift
        self.assertFalse(fc.quarantine_probation_due({"current_config": self.cfg}, {}))

    def test_not_due_before_the_wait(self):
        t = int(time.time()) - 1000
        self.write_cover(t)
        self.bench("sigC", "C", at=timefmt_iso(t - 3600))
        self.assertFalse(fc.quarantine_probation_due({"current_config": self.cfg}, {}))

    def test_opt_out_keeps_benches(self):
        t = int(time.time()) - 7200
        self.write_cover(t)
        self.bench("sigC", "C", at=timefmt_iso(t - 3600))
        d = {"defaults": {"crash_probation": False}}
        self.assertFalse(fc.quarantine_probation_due({"current_config": self.cfg}, d))
        self.assertEqual(fc.load_qstate(self.cfg)["catalog"]["sigC"]["disposition"],
                         fc.qm.DISABLED)

    def _crash(self, sig):
        s = {"name": "c", "exhausted_sigs": [], "current_config": self.cfg,
             "triage_bug_sig": None, "incidents": [{"kind": "crash"}]}
        with mock.patch.object(fc, "latest_panic_signature", return_value=sig), \
             mock.patch.object(fc, "route_bug_registry") as route, \
             mock.patch.object(fc, "begin_triage", return_value=True) as begin:
            started = fc.handle_crash(s, {}, {"panics": ["p.panic"]})
        route.assert_called_once()                         # still an incident
        return s, started, begin

    def test_recurrence_rebenches_without_triage(self):
        self.bench("sigC", "C")
        qs = fc.load_qstate(self.cfg)
        fc.qm.unbench(qs, "sigC")
        fc.save_qstate(self.cfg, qs)
        s, started, begin = self._crash("sigC")
        self.assertFalse(started)
        begin.assert_not_called()
        rec = fc.load_qstate(self.cfg)["catalog"]["sigC"]
        self.assertEqual(rec["disposition"], fc.qm.DISABLED)
        self.assertEqual(rec["escaped_count"], 0)
        self.assertEqual(self.disabled(), ["C"])
        self.assertEqual(s["incidents"][-1]["decision"], "re-benched (probation)")
        self.assertIn("probation: sigC recurred in window 1; re-benched C", self.lines)
        self.assertFalse(any("ESCAPED" in x for x in self.lines))

    def test_status_shows_probation(self):
        self.bench("sigC", "C")
        qs = fc.load_qstate(self.cfg)
        fc.qm.unbench(qs, "sigC")
        out = "\n".join(fc.quarantine_lines(self.cfg, qs))
        self.assertIn("probation since", out)
        self.assertIn("(w1)", out)
        self.assertIn("1 probation", out)

    def test_other_signature_follows_normal_path(self):
        self.bench("sigC", "C")
        qs = fc.load_qstate(self.cfg)
        fc.qm.unbench(qs, "sigC")
        fc.qm.on_crash(qs, "sigD", None)                    # seen once already
        fc.save_qstate(self.cfg, qs)
        s, started, begin = self._crash("sigD")
        self.assertTrue(started)
        begin.assert_called_once()
        self.assertEqual(fc.load_qstate(self.cfg)["catalog"]["sigC"]["disposition"],
                         fc.qm.PROBATION)


def timefmt_iso(epoch):
    from datetime import datetime
    return datetime.fromtimestamp(epoch).astimezone().isoformat()
