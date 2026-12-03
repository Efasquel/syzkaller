#!/usr/bin/env python3
"""Tests for fuzz-session liveness and scratch handling.

Both bugs covered here produced the same class of failure: a healthy thing
reported as dead, or an impossible cleanup reported as work."""

import contextlib
import errno
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


def _load():
    path = Path(__file__).resolve().parent.parent / "fuzz-session.py"
    spec = importlib.util.spec_from_file_location("fuzz_session", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fs = _load()


class PidAliveTest(unittest.TestCase):
    """os.kill(pid, 0) distinguishes three cases, and only one of them is death."""

    def test_live_process_is_alive(self):
        self.assertTrue(fs.pid_alive(os.getpid()))

    def test_eperm_means_alive_not_dead(self):
        """EPERM says the process EXISTS but belongs to another user. The
        campaign runs as `fuzz` and is inspected from an admin account, so
        reading EPERM as death made every cross-user check lie -- it reported a
        manager with twenty hours of uptime as crashed, and stop_one() then
        refused to signal it."""
        def eperm(pid, sig):
            raise PermissionError(errno.EPERM, "Operation not permitted")
        with mock.patch.object(fs.os, "kill", eperm):
            self.assertTrue(fs.pid_alive(4242))

    def test_esrch_means_dead(self):
        def esrch(pid, sig):
            raise ProcessLookupError(errno.ESRCH, "No such process")
        with mock.patch.object(fs.os, "kill", esrch):
            self.assertFalse(fs.pid_alive(4242))

    def test_no_pid_is_dead(self):
        self.assertFalse(fs.pid_alive(None))
        self.assertFalse(fs.pid_alive(0))

    def test_pid_from_a_previous_boot_is_dead(self):
        """Otherwise a stale record reads as running after every panic-reboot,
        and the stop path signals whatever inherited the number."""
        with mock.patch.object(fs, "boot_epoch", lambda: 2000):
            self.assertFalse(fs.pid_alive(os.getpid(), rec_boot=1000))

    def test_matching_boot_epoch_is_checked_normally(self):
        with mock.patch.object(fs, "boot_epoch", lambda: 1000):
            self.assertTrue(fs.pid_alive(os.getpid(), rec_boot=1000))

    def test_ntp_drift_of_the_boot_epoch_is_the_same_boot(self):
        """kern.boottime is wall clock minus uptime, so an NTP correction moves
        it. A one-second drift made a live manager read as dead: the next resume
        killed its executor as an orphan and started a second manager that died
        on the http port, every ten minutes, for over an hour."""
        with mock.patch.object(fs, "boot_epoch", lambda: 1791805751):
            self.assertTrue(fs.pid_alive(os.getpid(), rec_boot=1791805750))
            self.assertTrue(fs.pid_alive(os.getpid(),
                                         rec_boot=1791805751 - fs.BOOT_EPOCH_SLACK))
            self.assertFalse(fs.pid_alive(os.getpid(),
                                          rec_boot=1791805750 - fs.BOOT_EPOCH_SLACK))


class BootUuidTest(unittest.TestCase):
    """kern.boottime is wall clock minus uptime, and in a VM guest the uptime clock
    stops while the HOST sleeps: on vm2652-2 it moved from 1796120363 (01/12 11:19,
    the real boot) to 1796256568 after 37.8 h of host sleep, with no reboot. The
    boot session uuid does not move, so it decides whenever both sides have one."""

    REAL_BOOT, AFTER_SLEEP = 1796120363, 1796256568

    def _clock(self, epoch, uuid):
        return mock.patch.multiple(fs, boot_epoch=lambda: epoch, boot_uuid=lambda: uuid)

    def test_same_uuid_is_the_same_boot_whatever_the_epoch_says(self):
        with self._clock(self.AFTER_SLEEP, "U1"):
            self.assertTrue(fs.pid_alive(os.getpid(), rec_boot=self.REAL_BOOT, rec_uuid="U1"))

    def test_another_uuid_is_another_boot_even_with_a_matching_epoch(self):
        with self._clock(1000, "U2"):
            self.assertFalse(fs.pid_alive(os.getpid(), rec_boot=1000, rec_uuid="U1"))

    def test_a_record_without_uuid_falls_back_to_the_epoch(self):
        with self._clock(self.AFTER_SLEEP, "U1"):
            self.assertFalse(fs.pid_alive(os.getpid(), rec_boot=self.REAL_BOOT))
            self.assertTrue(fs.pid_alive(os.getpid(), rec_boot=self.AFTER_SLEEP))

    def test_an_unknown_current_uuid_falls_back_to_the_epoch(self):
        with self._clock(1000, None):
            self.assertTrue(fs.pid_alive(os.getpid(), rec_boot=1000, rec_uuid="U1"))
            self.assertFalse(fs.pid_alive(os.getpid(), rec_boot=5000, rec_uuid="U1"))


CFG = "/Users/Shared/fuzz-run/campaigns/c/x/x-1/c.x-1.cfg"
MANAGER = "/Users/Shared/fuzz-run/bin/syz-manager -config %s -bench /w/bench.json" % CFG


class IsManagerForTest(unittest.TestCase):
    def test_a_manager_of_this_config(self):
        self.assertTrue(fs.is_manager_for(MANAGER, CFG))

    def test_not_a_manager_of_this_config(self):
        self.assertFalse(fs.is_manager_for(MANAGER, CFG + ".other"))
        self.assertFalse(fs.is_manager_for(MANAGER.replace("syz-manager", "syz-executor"), CFG))
        self.assertFalse(fs.is_manager_for("/bin/syz-manager -config", CFG))
        self.assertFalse(fs.is_manager_for("", CFG))
        self.assertFalse(fs.is_manager_for(MANAGER, None))

    def test_session_manager_pids_reads_ps(self):
        ps = ("  1 /sbin/launchd\n 688 %s\n 700 /bin/syz-manager -config /other.cfg\n"
              " 701 vim %s\n" % (MANAGER, CFG))
        run = mock.Mock(return_value=mock.Mock(stdout=ps))
        with mock.patch.object(fs.subprocess, "run", run):
            self.assertEqual(fs.session_manager_pids(CFG), [688])


class StatePidAliveIdentityTest(unittest.TestCase):
    """A live pid running this session's config is this session's manager, even
    when the boot check (fooled by the clock) says the record is from another boot."""

    def _check(self, args):
        state = {"pid": os.getpid(), "boot_epoch": 1000, "config": CFG}
        with mock.patch.multiple(fs, boot_epoch=lambda: 999999, boot_uuid=lambda: None,
                                 proc_args=lambda pid: args):
            return fs.state_pid_alive(state)

    def test_disowned_by_the_clock_but_runs_our_config(self):
        self.assertTrue(self._check(MANAGER))

    def test_disowned_and_running_something_else(self):
        self.assertFalse(self._check("/usr/bin/vim notes.txt"))


class TerminateTest(unittest.TestCase):
    def _run(self, dies_on):
        alive, sent = {4242}, []

        def kill(pid, sig):
            sent.append(sig)
            if sig in dies_on:
                alive.discard(pid)
        with mock.patch.object(fs.os, "kill", kill), \
                mock.patch.object(fs, "_still_running", lambda pids: [p for p in pids if p in alive]), \
                mock.patch.multiple(fs, proc_state=lambda p: "S", unkillable=lambda p: False), \
                mock.patch.object(fs.time, "sleep"), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return fs.terminate([4242], "'s'"), sent

    def test_graceful_exit_needs_only_sigint(self):
        self.assertEqual(self._run({fs.signal.SIGINT}), ([], [fs.signal.SIGINT]))

    def test_escalates_and_reports_a_survivor(self):
        left, sent = self._run(set())
        self.assertEqual(left, [4242])
        self.assertEqual(sent, [fs.signal.SIGINT, fs.signal.SIGTERM, fs.signal.SIGKILL])


class StopOneTest(unittest.TestCase):
    """01/12/2026: after a host sleep the record disowned its live manager, stop
    printed "not running", and every resume then failed on the http port."""

    def _stop(self, manager_pids, record_alive, survivors=()):
        state = {"id": "s", "pid": 688, "config": CFG, "http": "127.0.0.1:56758",
                 "status": "running"}
        term = mock.Mock(return_value=list(survivors))
        out = io.StringIO()
        with mock.patch.multiple(fs, load_state=lambda sid: state, save_state=mock.Mock(),
                                 session_manager_pids=lambda cfg: list(manager_pids),
                                 state_pid_alive=lambda st: record_alive,
                                 stop_executors=mock.Mock(), clean_scratch=lambda sid: 0,
                                 reap_trash=lambda: 0, wait_port_free=lambda http: None,
                                 terminate=term), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            fs.stop_one("s")
        return state, term, out.getvalue()

    def test_a_manager_the_record_disowned_is_still_stopped(self):
        state, term, out = self._stop([688], record_alive=False)
        term.assert_called_once()
        self.assertEqual(term.call_args[0][0], {688})
        self.assertEqual(state["status"], "stopped")
        self.assertNotIn("is not running", out)

    def test_nothing_running_is_reported_as_such(self):
        state, term, out = self._stop([], record_alive=False)
        term.assert_not_called()
        self.assertIn("is not running", out)
        self.assertEqual(state["status"], "crashed")

    def test_a_survivor_is_not_reported_as_stopped(self):
        _, _, out = self._stop([688], record_alive=True, survivors=[688])
        self.assertIn("NOT fully stopped", out)
        self.assertNotIn("stopped 's'", out)


class ReclaimOwnPortTest(unittest.TestCase):
    def _reclaim(self, holder, args, running=False):
        term = mock.Mock(return_value=[])
        with mock.patch.multiple(fs, proc_args=lambda pid: args, terminate=term,
                                 refresh_status=lambda sid: {"status": "running" if running else "crashed"},
                                 session_manager_pids=lambda cfg: [], wait_port_free=lambda http: None), \
                contextlib.redirect_stderr(io.StringIO()):
            return fs.reclaim_own_port("s", CFG, "127.0.0.1:56758", holder), term

    def test_free_or_anonymous_port_is_left_alone(self):
        self.assertEqual(self._reclaim(None, MANAGER)[0], None)
        self.assertIs(self._reclaim(True, MANAGER)[0], True)

    def test_another_sessions_manager_is_left_alone(self):
        holder, term = self._reclaim(700, "/bin/syz-manager -config /other.cfg")
        self.assertEqual(holder, 700)
        term.assert_not_called()

    def test_our_tracked_live_manager_is_left_alone(self):
        holder, term = self._reclaim(688, MANAGER, running=True)
        self.assertEqual(holder, 688)
        term.assert_not_called()

    def test_our_lost_manager_is_stopped_and_the_port_freed(self):
        holder, term = self._reclaim(688, MANAGER)
        self.assertIsNone(holder)
        term.assert_called_once()
        self.assertEqual(term.call_args[0][0], [688])


class LatestRunLogTest(unittest.TestCase):
    def test_latest_started_run_wins_over_latest_written(self):
        """A manager that outlived its record keeps appending to its own log;
        by mtime its run stayed 'latest' and every incident re-measured from it,
        adding the same hours to the fuzzing budget again and again."""
        with tempfile.TemporaryDirectory() as wd:
            res = Path(wd) / "results"
            res.mkdir()
            old = res / "run-20261012-140038.log"
            new = res / "run-20261012-144336.log"
            new.write_text("died at startup\n")
            old.write_text("still running\n")
            os.utime(new, (1000, 1000))
            os.utime(old, (2000, 2000))           # the old one was written last
            self.assertEqual(fs.latest_run_log(wd), new)


class PortInUseTest(unittest.TestCase):
    def test_listener_is_reported_and_free_port_is_not(self):
        import socket
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            self.assertTrue(fs.port_in_use("127.0.0.1:%d" % port))
        finally:
            srv.close()
        self.assertIsNone(fs.port_in_use("127.0.0.1:%d" % port))

    def test_no_http_is_not_checked(self):
        self.assertIsNone(fs.port_in_use(""))
        self.assertIsNone(fs.port_in_use("bogus"))


class WaitPortFreeTest(unittest.TestCase):
    def _run(self, answers, timeout=10):
        from unittest import mock
        calls = iter(answers)
        with mock.patch.object(fs, "port_in_use", side_effect=lambda h: next(calls)), \
                mock.patch.object(fs.time, "sleep") as sleep, \
                mock.patch("sys.stdout"):
            return fs.wait_port_free("127.0.0.1:1", timeout=timeout), sleep.call_count

    def test_a_listener_is_returned_without_waiting(self):
        self.assertEqual(self._run([1234]), (1234, 0))

    def test_free_port_returns_none_at_once(self):
        self.assertEqual(self._run([None]), (None, 0))

    def test_busy_without_listener_is_waited_out(self):
        # bind refused, nothing listening (sockets still closing), then free
        self.assertEqual(self._run([True, True, None]), (None, 2))

    def test_still_busy_after_timeout_is_reported(self):
        from unittest import mock
        clock = iter(range(0, 1000, 5))
        with mock.patch.object(fs.time, "time", side_effect=lambda: next(clock)):
            holder, _ = self._run([True] * 100, timeout=10)
        self.assertIs(holder, True)


class RetireScratchTest(unittest.TestCase):
    """Scratch dirs live in sticky /tmp, so only their owner can rename them."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.scratch = self.dir / "syz-exec-sid-0"
        self.scratch.mkdir()
        (self.scratch / "child").mkdir()

    def test_rename_is_the_normal_path(self):
        with mock.patch.object(fs, "EXEC_SCRATCH_BASE", self.dir):
            trash = fs.retire_scratch(self.scratch)
        self.assertIsNotNone(trash)
        self.assertFalse(self.scratch.exists())
        self.assertTrue(Path(trash).is_dir())

    def test_eperm_does_not_walk_the_tree(self):
        """The fallback walked all 65,535 subdirectories, failed on each,
        swallowed the error and deleted nothing -- minutes that looked exactly
        like a hung stop."""
        walked = []

        def eperm(a, b):
            raise OSError(errno.EPERM, "Operation not permitted")

        with mock.patch.object(fs, "EXEC_SCRATCH_BASE", self.dir), \
             mock.patch.object(fs.os, "rename", eperm), \
             mock.patch.object(fs.shutil, "rmtree",
                               lambda *a, **k: walked.append(a)):
            self.assertIsNone(fs.retire_scratch(self.scratch))
        self.assertEqual(walked, [])          # never started the walk
        self.assertTrue(self.scratch.exists())  # left for its owner

    def test_exdev_does_fall_back_to_a_delete(self):
        """Cross-device is the one case where the rename is impossible but the
        removal is not."""
        walked = []

        def exdev(a, b):
            raise OSError(errno.EXDEV, "Cross-device link")

        with mock.patch.object(fs, "EXEC_SCRATCH_BASE", self.dir), \
             mock.patch.object(fs.os, "rename", exdev), \
             mock.patch.object(fs.shutil, "rmtree",
                               lambda *a, **k: walked.append(a)):
            fs.retire_scratch(self.scratch)
        self.assertEqual(len(walked), 1)

    def test_missing_dir_is_a_no_op(self):
        self.assertIsNone(fs.retire_scratch(self.dir / "absent"))


class ExecutorLogNameTest(unittest.TestCase):
    def test_executor_logs_are_named_after_their_run(self):
        st = {"stdout": "/w/results/run-20261027-162756.log"}
        self.assertEqual(fs.run_stamp_prefix(st), "20261027-162756-")
        self.assertEqual(fs.run_stamp_prefix(Path("/w/results/run-20261027-162756.log")),
                         "20261027-162756-")
        # no run log: the old executor-<n>.log name
        self.assertEqual(fs.run_stamp_prefix({}), "")


class RpcPortTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.log = self.dir / "run.log"

    def test_reads_the_port(self):
        self.log.write_text("blah\nserving rpc on tcp://53481\n")
        self.assertEqual(fs.wait_for_rpc_port(self.log, timeout=1), 53481)

    def test_timeout_returns_none(self):
        self.log.write_text("nothing here\n")
        self.assertIsNone(fs.wait_for_rpc_port(self.log, timeout=0.2))

    def test_gives_up_early_when_the_manager_dies(self):
        """No point burning the whole timeout on a corpse."""
        self.log.write_text("starting\n")
        with mock.patch.object(fs, "pid_alive", lambda *a, **k: False):
            self.assertIsNone(fs.wait_for_rpc_port(self.log, timeout=30, pid=999))

    def test_gives_up_early_on_a_dead_child_that_is_still_a_zombie(self):
        """The real case, unmocked: `start` launches the manager as its child,
        and a child that dies after the first second is a zombie that
        kill(pid, 0) -- pid_alive -- still calls alive. The wait used to sit
        out the whole timeout on it (5 minutes for a manager dead at 7s)."""
        import subprocess
        import time
        self.log.write_text("starting\n")
        child = subprocess.Popen(["/usr/bin/true"])
        time.sleep(0.3)                          # exited, not yet reaped
        self.assertTrue(fs.pid_alive(child.pid))  # what fooled the wait
        t0 = time.time()
        self.assertIsNone(fs.wait_for_rpc_port(self.log, timeout=60, pid=child.pid))
        self.assertLess(time.time() - t0, 15)    # the 5s grace, not the 60s timeout

    def test_timeout_is_generous_enough_for_a_large_grammar(self):
        """A 91-syscall config took 96s to serve; a 60s cap cost it an hour of
        budget sitting idle with no executor."""
        self.assertGreaterEqual(fs.RPC_PORT_TIMEOUT, 120)


class OrphanExecutorTest(unittest.TestCase):
    """The executor holds the coverage device EXCLUSIVELY, so one wedged in the
    kernel makes every later manager die with 'open of kcov device failed
    (errno 16)'. No restart can succeed until it is gone -- which is how a single
    hung program turned a campaign into a halt rather than a recovery."""

    def _ps(self, lines):
        out = "PID COMMAND\n" + "".join(lines)
        return mock.patch.object(fs.subprocess, "run",
                                 lambda *a, **k: type("R", (), {"stdout": out})())

    def test_untracked_executor_is_an_orphan(self):
        with self._ps(["  527 %s exec\n" % fs.EXECUTOR_BIN]):
            self.assertEqual([p for p, _ in fs.orphan_executors({})], [527])

    def test_this_sessions_own_executors_are_left_alone(self):
        state = {"executors": [{"pid": 527}]}
        with self._ps(["  527 %s exec\n" % fs.EXECUTOR_BIN]):
            self.assertEqual(fs.orphan_executors(state), [])

    def test_only_our_executor_binary_is_touched(self):
        """Nothing outside this tree is ever killed."""
        with self._ps(["  900 /somewhere/else/syz-executor exec\n"]):
            self.assertEqual(fs.orphan_executors({}), [])

    def test_an_executor_staged_under_executor_name_is_ours(self):
        """With executor_name the executor runs from a copy in its scratch dir,
        not the built binary: matching the binary alone never reaped these,
        and a stuck `exec` of one outlived every stop."""
        staged = "%s/syz-exec-smoke.Fake_bsdB-2-0/syz-executor" % fs.EXEC_SCRATCH_BASE
        with self._ps(["  68890 %s exec\n" % staged,
                       "  900 /elsewhere/syz-exec-x-0/syz-executor exec\n"]):
            self.assertEqual([p for p, _ in fs.orphan_executors({})], [68890])
            self.assertEqual([p for p, _ in fs.scratch_processes(
                "%s/syz-exec-smoke.Fake_bsdB-2-0" % fs.EXEC_SCRATCH_BASE)], [68890])
            self.assertEqual(fs.scratch_processes(
                "%s/syz-exec-other-0" % fs.EXEC_SCRATCH_BASE), [])

    def test_a_renamed_staged_executor_is_ours_too(self):
        """executor_name renames the staged copy (bluetoothd): nothing in its
        command line says syz-executor, only the scratch path does."""
        staged = "%s/syz-exec-camp.item-1-0/bluetoothd" % fs.EXEC_SCRATCH_BASE
        with self._ps(["  700 %s exec\n" % staged,
                       "  701 /usr/sbin/bluetoothd\n"]):                 # the real daemon
            self.assertEqual([p for p, _ in fs.orphan_executors({})], [700])

    def test_another_users_executor_is_not_reported_stuck(self):
        """It was never signalled (PermissionError), so 'survived SIGKILL, reboot'
        would be a false diagnosis; the start goes ahead as it used to."""
        def eperm(pid, sig):
            raise PermissionError("nope")
        with self._ps(["  527 %s exec\n" % fs.EXECUTOR_BIN]), \
             mock.patch.object(fs, "proc_state", lambda pid: "S"), \
             mock.patch.object(fs.os, "kill", eperm), \
             mock.patch.object(fs.time, "sleep", lambda n: None):
            freed, stuck = fs.reap_orphan_executors({})
        self.assertEqual((freed, stuck), (0, []))

    def test_a_killed_executor_briefly_uninterruptible_is_waited_for(self):
        """STAT U at the first look, gone at the third: not wedged. Breaking out
        on the first U declared a reboot for a process two seconds from exiting."""
        polls = []

        def ps(*a, **k):
            polls.append(1)
            return type("R", (), {"stdout": "PID COMMAND\n" + (
                "  527 %s exec\n" % fs.EXECUTOR_BIN if len(polls) < 4 else "")})()
        with mock.patch.object(fs.subprocess, "run", ps), \
             mock.patch.object(fs, "proc_state", lambda pid: "U"), \
             mock.patch.object(fs.os, "kill", lambda pid, sig: None), \
             mock.patch.object(fs.time, "sleep", lambda n: None):
            freed, stuck = fs.reap_orphan_executors({})
        self.assertEqual((freed, stuck), (1, []))

    def test_nothing_running_is_no_orphans(self):
        with self._ps([]):
            self.assertEqual(fs.orphan_executors({}), [])

    def test_reap_kills_a_normal_orphan(self):
        killed = []
        ps = lambda *a, **k: type("R", (), {                      # gone once killed
            "stdout": "PID COMMAND\n" + ("" if killed else "  527 %s exec\n" % fs.EXECUTOR_BIN)})()
        with mock.patch.object(fs.subprocess, "run", ps), \
             mock.patch.object(fs, "proc_state", lambda pid: "S"), \
             mock.patch.object(fs.os, "kill", lambda pid, sig: killed.append(pid)), \
             mock.patch.object(fs.time, "sleep", lambda n: None):
            freed, wedged = fs.reap_orphan_executors({})
        self.assertIn(527, killed)
        self.assertEqual((freed, wedged), (1, []))

    def test_an_orphan_that_takes_a_few_seconds_to_die_is_waited_for(self):
        """One second was not enough for an executor torn down mid-syscall: the
        start went ahead and the new executor died on a held device."""
        polls = []

        def ps(*a, **k):
            polls.append(1)
            alive = len(polls) < 5                               # exits on the 5th look
            return type("R", (), {"stdout": "PID COMMAND\n" + (
                "  527 %s exec\n" % fs.EXECUTOR_BIN if alive else "")})()
        with mock.patch.object(fs.subprocess, "run", ps), \
             mock.patch.object(fs, "proc_state", lambda pid: "S"), \
             mock.patch.object(fs.os, "kill", lambda pid, sig: None), \
             mock.patch.object(fs.time, "sleep", lambda n: None):
            freed, stuck = fs.reap_orphan_executors({})
        self.assertEqual((freed, stuck), (1, []))

    def test_an_orphan_still_alive_after_the_wait_is_reported_stuck(self):
        """Not in STAT U, yet it never exits: starting a manager beside it fails
        the same way, so the caller must be told a reboot is needed."""
        with self._ps(["  527 %s exec\n" % fs.EXECUTOR_BIN]), \
             mock.patch.object(fs, "proc_state", lambda pid: "E"), \
             mock.patch.object(fs.os, "kill", lambda pid, sig: None), \
             mock.patch.object(fs.time, "sleep", lambda n: None):
            freed, stuck = fs.reap_orphan_executors({})
        self.assertEqual((freed, stuck), (0, [527]))

    def test_a_permission_error_does_not_raise(self):
        """Killing another user's executor needs sudo; that must warn, not crash
        the session start."""
        def eperm(pid, sig):
            raise PermissionError("nope")
        with self._ps(["  527 %s exec\n" % fs.EXECUTOR_BIN]), \
             mock.patch.object(fs, "proc_state", lambda pid: "S"), \
             mock.patch.object(fs.os, "kill", eperm), \
             mock.patch.object(fs.time, "sleep", lambda n: None):
            fs.reap_orphan_executors({})


class UnkillableTest(unittest.TestCase):
    """STAT 'U' is uninterruptible sleep: the thread is inside a kernel call
    that never returns and never checks for signals, so SIGKILL is only QUEUED.
    This is what a real driver hang looks like from userspace, and it is the one
    case where the honest answer is 'only a reboot clears this'."""

    def test_u_state_is_unkillable(self):
        with mock.patch.object(fs, "proc_state", lambda pid: "U"):
            self.assertTrue(fs.unkillable(527))

    def test_ordinary_states_are_killable(self):
        for st in ("S", "R", "S+", "Ss", "Z"):
            with mock.patch.object(fs, "proc_state", lambda pid, _s=st: _s):
                self.assertFalse(fs.unkillable(1), st)

    def test_a_gone_process_is_not_unkillable(self):
        with mock.patch.object(fs, "proc_state", lambda pid: ""):
            self.assertFalse(fs.unkillable(999999))

    def test_reap_does_not_bother_signalling_a_wedged_process(self):
        """SIGKILL cannot reach it, so sending one is noise that also looks like
        the problem was addressed."""
        killed = []
        with self._ps_u(["  527 %s exec\n" % fs.EXECUTOR_BIN]), \
             mock.patch.object(fs, "proc_state", lambda pid: "U"), \
             mock.patch.object(fs.os, "kill", lambda pid, sig: killed.append(pid)), \
             mock.patch.object(fs.time, "sleep", lambda n: None):
            freed, wedged = fs.reap_orphan_executors({})
        self.assertEqual(killed, [])
        self.assertEqual(wedged, [527])

    def _ps_u(self, lines):
        out = "PID COMMAND\n" + "".join(lines)
        return mock.patch.object(fs.subprocess, "run",
                                 lambda *a, **k: type("R", (), {"stdout": out})())


class DiagnoseHangTest(unittest.TestCase):
    """A wedged executor is blocked in ONE call, so unlike a crash -- where the
    fault is state-dependent and you need the whole sequence -- the stack IS the
    answer. Seconds and no reboots, against a minimizer that costs a reboot per
    positive probe."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())

    def _sample(self, body, rc=0):
        return mock.patch.object(
            fs, "_run_capture", lambda cmd, timeout=90: (rc, body))

    def test_extracts_the_blocked_call(self):
        body = ("Thread 0x1\n"
                "  2000 IOConnectCallMethod  (in IOKit)\n"
                "  2000 unrelated_frame  (in libsystem)\n")
        with self._sample(body), \
             mock.patch.object(fs, "proc_state", lambda pid: "U"):
            res = fs.diagnose_hang([527], self.dir)
        pid, path, frames = res[0]
        self.assertEqual(pid, 527)
        self.assertTrue(Path(path).is_file())
        self.assertTrue(any("IOConnectCallMethod" in f for f in frames))
        self.assertFalse(any("unrelated_frame" in f for f in frames))

    def test_saves_the_full_dump_not_just_the_matches(self):
        """The filter is a convenience; the evidence is the whole stack."""
        body = "Thread 0x1\n  2000 mach_msg_trap\n  2000 something_else\n"
        with self._sample(body), mock.patch.object(fs, "proc_state", lambda pid: "U"):
            _, path, _ = fs.diagnose_hang([527], self.dir)[0]
        self.assertIn("something_else", Path(path).read_text())

    def test_no_stack_is_reported_not_faked(self):
        """Both tools need root for another user's process; that must be said,
        not silently produce an empty result that looks like a clean stack."""
        with self._sample("", rc=1), mock.patch.object(fs, "proc_state", lambda pid: "U"):
            pid, path, frames = fs.diagnose_hang([527], self.dir)[0]
        self.assertIsNone(path)
        self.assertEqual(frames, [])

    def test_no_wedged_process_is_not_an_error(self):
        with mock.patch.object(fs, "orphan_executors", lambda st: []):
            self.assertEqual(fs.diagnose_hang(None, self.dir), [])

    def test_finds_wedged_executors_when_no_pid_given(self):
        with mock.patch.object(fs, "orphan_executors",
                               lambda st: [(527, "syz-executor exec")]), \
             mock.patch.object(fs, "unkillable", lambda pid: True), \
             mock.patch.object(fs, "proc_state", lambda pid: "U"), \
             self._sample("  IOAVBFamily::doSomething\n"):
            res = fs.diagnose_hang(None, self.dir)
        self.assertEqual(res[0][0], 527)
        self.assertTrue(any("IOAVB" in f for f in res[0][2]))


class RunTimelineTest(unittest.TestCase):
    """The two instants the campaign clocks are cut at: the first executed
    program (end of preparation) and the run's last sign of life."""

    LOG = ("2026/10/12 14:00:40 serving rpc on tcp://49246\n"
           "2026/10/12 14:00:40 no VMs started (type=none)\n"
           "2026/10/12 14:00:41 candidates=0 corpus=0 coverage=0 exec total=0 (0/sec)\n"
           "2026/10/12 14:00:50 candidates=0 corpus=0 coverage=0 exec total=456 (41/sec)\n"
           "2026/10/12 14:01:00 candidates=0 corpus=0 coverage=0 exec total=1064 (50/sec)\n"
           "SYZ-EXECUTOR: PREEMPTED (errno 4)\n")

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.log = self.dir / "run-20261012-140038.log"
        self.log.write_text(self.LOG)

    def tearDown(self):
        self._tmp.cleanup()

    def _epoch(self, hms):
        from datetime import datetime
        return datetime.strptime("20261012" + hms, "%Y%m%d%H%M%S").timestamp()

    def test_fuzzing_starts_at_the_first_nonzero_exec_total(self):
        self.assertEqual(fs.run_fuzz_start_epoch(self.log), self._epoch("140050"))

    def test_a_run_that_never_executed_has_no_fuzz_start(self):
        self.log.write_text(self.LOG.split("2026/10/12 14:00:50")[0])
        self.assertIsNone(fs.run_fuzz_start_epoch(self.log))

    def test_last_activity_is_the_newest_timestamped_line(self):
        """The trailing executor line has no timestamp and is skipped."""
        self.assertEqual(fs.run_last_activity_epoch(self.log), self._epoch("140100"))

    def test_a_newer_cover_log_extends_the_run(self):
        cover = self.dir / "cover.log"
        cover.write_text("0x1\n")
        later = self._epoch("140105")
        os.utime(cover, (later, later))
        self.assertEqual(fs.run_last_activity_epoch(self.log, cover), later)

    def test_missing_log_is_none(self):
        self.assertIsNone(fs.run_fuzz_start_epoch(self.dir / "nope.log"))
        self.assertIsNone(fs.run_last_activity_epoch(self.dir / "nope.log"))


if __name__ == "__main__":
    unittest.main(verbosity=1)


class StatusLayoutTest(unittest.TestCase):
    """The session view is laid out like the campaign's: session / config /
    stats / incidents blocks, run-vs-total figures, 14-wide labels."""

    def _lines(self, state, alive, rate=78):
        metrics = {k: "" for k in fs.BENCH_KEYS}
        metrics["uptime"] = 3723
        with mock.patch.object(fs, "refresh_status", lambda sid: state), \
             mock.patch.object(fs, "latest_bench", lambda wd: None), \
             mock.patch.object(fs, "bench_metrics", lambda b: metrics), \
             mock.patch.object(fs, "run_log_stats",
                               lambda wd: {"exec total": 1214880, "rate": rate,
                                           "coverage": 9412, "corpus": 8114}), \
             mock.patch.object(fs, "session_exec_lifetime", lambda wd: 48117004), \
             mock.patch.object(fs, "crash_events", lambda st: {"crash": 4}), \
             mock.patch.object(fs, "live_executors", lambda st: [{"pid": 1}]), \
             mock.patch.object(fs, "state_pid_alive", lambda st: alive), \
             mock.patch.object(fs, "cover_log_path", lambda st: Path("/nonexistent/cover")), \
             mock.patch.object(fs, "cover_log_archives", lambda wd: []), \
             mock.patch.object(fs, "load_config", lambda p: {}), \
             mock.patch.object(fs, "style", type(fs.style)(False)):
            return fs.status_lines("sid")

    def _state(self, status):
        return {"status": status, "pid": 4120, "workdir": "/w", "config": "/c.cfg",
                "run_count": 3, "started_at": "s", "stopped_at": "2026-10-19T10:00:00",
                "stdout": "/log", "http": "127.0.0.1:1"}

    def test_running_session(self):
        lines = self._lines(self._state("running"), alive=True)
        self.assertEqual(lines[:3], ["session:", "  name        : sid",
                                     "  status      : RUNNING  for 1h 02m 03s"])
        rows = {ln.split(":")[0].strip(): ln.split(": ", 1)[1] for ln in lines if ": " in ln}
        self.assertEqual(rows["manager"], "pid 4120, 1 executor(s) live (pids 1)")
        self.assertEqual(rows["web ui"], "http://127.0.0.1:1")
        self.assertEqual(rows["exec total"], "1,214,880 (total: 48,117,004)")
        self.assertEqual(rows["exec rate"], "78/s now")
        self.assertEqual(rows["crashes"], "4")
        self.assertEqual(rows["hangs"], "0")

    def test_stopped_session(self):
        lines = self._lines(self._state("stopped"), alive=False)
        self.assertEqual(lines[2], "  status      : STOPPED  since %s"
                         % fs.timefmt.fmt("2026-10-19T10:00:00"))
        rows = {ln.split(":")[0].strip(): ln.split(": ", 1)[1] for ln in lines if ": " in ln}
        self.assertEqual(rows["manager"], "down")
        self.assertNotIn("web ui", rows)

    def test_two_blocks_one_scope_each(self):
        lines = self._lines(self._state("running"), alive=True)
        cfg = next(i for i, ln in enumerate(lines) if ln.startswith("config ("))
        self.assertEqual(lines[cfg - 1], "")
        # the session's own rows (process, incidents) come before the config block
        self.assertLess(lines.index("  crashes     : 4"), cfg)
        # the target and its numbers after it
        self.assertGreater(lines.index("  exec total  : 1,214,880 (total: 48,117,004)"), cfg)
        self.assertGreater(lines.index("  corpus      : 8114 program(s)"), cfg)


class InspectBasicBlocksTest(unittest.TestCase):
    def test_inspect_counts_blocks_from_this_run_and_all_archived_runs(self):
        import io as _io, json as _json, contextlib as _ctx
        with tempfile.TemporaryDirectory() as tmp:
            wd = Path(tmp) / "wd"
            (wd / "results").mkdir(parents=True)
            (wd / "cover.log").write_text("0x1\n0x2\n0x3\n")
            (wd / "results/cover-1.log").write_text("0x2\n0x3\n0x4\n0x5\n")
            state = {"id": "s", "status": "stopped", "workdir": str(wd), "config": None}
            buf = _io.StringIO()
            with mock.patch.object(fs, "resolve_id", lambda t: "s"), \
                 mock.patch.object(fs, "refresh_status", lambda sid: state), \
                 mock.patch.object(fs, "run_start_epoch", lambda wd: None), \
                 mock.patch.object(fs, "run_log_stats", lambda wd: {"exec total": "", "coverage": "", "rate": "", "corpus": ""}), \
                 mock.patch.object(fs, "state_pid_alive", lambda st: False), \
                 mock.patch.object(fs, "crash_events", lambda st: {}), \
                 mock.patch.object(fs, "uncollected_run", lambda st: None), \
                 _ctx.redirect_stdout(buf):
                fs.cmd_inspect("s")
        out = _json.loads(buf.getvalue())
        self.assertEqual((out["bb_run"], out["bb_all"]), (3, 5))
        self.assertEqual(out["executors"], 0)
        self.assertIsNone(out["exec_lifetime"])          # no run log carries a stat line
        self.assertEqual(out["cover_log"], str(wd / "cover.log"))


class ArchiveUnionCacheTest(unittest.TestCase):
    """Archived cover logs are immutable, so their union is cached and only
    rebuilt when the archive list changes."""

    def test_union_is_cached_and_invalidated_by_a_new_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            wd = Path(tmp)
            (wd / "results").mkdir()
            (wd / "results/cover-1.log").write_text("0x1\n0x2\n")
            (wd / "cover.log").write_text("0x2\n0x3\n")
            state = {"workdir": str(wd), "config": None}
            self.assertEqual(fs.bb_all_runs(state), 3)
            cache = wd / "results/.cover-union.json"
            self.assertTrue(cache.exists())
            # A cached union is served even if the archive's content is edited
            # behind its back (same name and size) -- that is the contract.
            (wd / "results/cover-1.log").write_text("0x8\n0x9\n")
            self.assertEqual(fs.bb_all_runs(state), 3)
            # A new archive changes the key and rebuilds it.
            (wd / "results/cover-2.log").write_text("0x4\n")
            self.assertEqual(fs.bb_all_runs(state), 5)     # 0x8 0x9 0x4 0x2 0x3


class CoverLogTimestampTest(unittest.TestCase):
    def test_pc_is_the_first_field_whatever_follows(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "cover.log").write_text("0x1 1761030412\n0x2 1761030412\n0x2\n\n")
            self.assertEqual(fs.bb_unique([Path(tmp, "cover.log")]), 2)


# A full, standalone template config: config new copies its box/runtime fields in
# standalone mode and takes only its experiment fields when a box.json exists.
_FULL_TEMPLATE = {
    "target": "darwin/arm64",
    "http": "127.0.0.1:56741",
    "workdir": "/old/workdir",
    "syzkaller": "/syz",
    "procs": 1,
    "type": "none",
    "cover": True,
    "kext_coverage": {"kcov_device": "/dev/pishi", "kext_id": 2, "cover_log": "cover.log"},
    "ring_buffer_size": 5,
    "kernel_obj": "/bkc/kernel",
    "sandbox": "none",
    "reproduce": False,
    "executor_name": "smcexec",
    "enable_syscalls": ["syz_IOServiceOpen$AppleSMC_AppleSMCClient"],
    "disable_syscalls": [],
}


class ConfigNewBoxTest(unittest.TestCase):
    """`config new` writes a standalone config without box.json, and only the
    experiment fields once box.json holds the machine's identity (§3)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cfgdir = self.root / "config"
        self.cfgdir.mkdir()
        self.wdroot = self.root / "workdir"
        (self.cfgdir / "AppleSMC_250101_cov.cfg").write_text(
            json.dumps(_FULL_TEMPLATE, indent=4) + "\n")

    def tearDown(self):
        self._tmp.cleanup()

    def _write_box(self):
        (self.cfgdir / "box.json").write_text(json.dumps({
            "target": "darwin/arm64", "http": "127.0.0.1:56741", "syzkaller": "/syz",
            "procs": 1, "type": "none", "kernel_obj": "/bkc/kernel",
            "sandbox": "none", "reproduce": False,
            "kext_coverage": {"kcov_device": "/dev/pishi"},
        }) + "\n")

    def _run_new(self, name, **kw):
        fs._ALL_CONFIGS = None                      # boilerplate_fallback caches it
        buf = io.StringIO()
        with mock.patch.object(fs, "CONFIG_DIR", self.cfgdir), \
             mock.patch.object(fs, "WORKDIR_ROOT", self.wdroot), \
             mock.patch.object(fs, "box_path", lambda: self.cfgdir / "box.json"), \
             mock.patch.object(fs, "KEXT_MAP_PATH", self.cfgdir / "absent.json"), \
             contextlib.redirect_stdout(buf):
            fs.cmd_new(name, kext_id=2, **kw)
        data = json.loads((self.cfgdir / ("%s.cfg" % name)).read_text())
        return data, buf.getvalue()

    def test_standalone_without_box_json(self):
        data, out = self._run_new("AppleSMC_260101_cov")
        # The full set of keys, including box and runtime fields.
        self.assertIn("workdir", data)
        self.assertIn("target", data)
        self.assertIn("kernel_obj", data)
        self.assertEqual(data["kext_coverage"].get("kcov_device"), "/dev/pishi")
        self.assertEqual(data["kext_coverage"].get("cover_log"), "cover.log")
        self.assertIn("workdir  :", out)

    def test_box_mode_writes_only_experiment_keys(self):
        self._write_box()
        data, out = self._run_new("AppleSMC_260101_cov")
        self.assertEqual(set(data), {"cover", "kext_coverage", "ring_buffer_size",
                                     "executor_name", "enable_syscalls"})
        # No box or runtime fields, and kext_coverage keeps only the experiment id.
        for k in ("workdir", "http", "target", "syzkaller", "kernel_obj", "sandbox"):
            self.assertNotIn(k, data)
        self.assertEqual(data["kext_coverage"], {"kext_id": 2})
        self.assertEqual(data["executor_name"], "smcexec")   # carried when known
        self.assertIn("box.json", out)
        self.assertIn("rendered per item", out)

    def test_full_flag_forces_standalone_even_with_box_json(self):
        self._write_box()
        data, out = self._run_new("AppleSMC_260101_cov", full=True)
        self.assertIn("workdir", data)
        self.assertIn("target", data)
        self.assertEqual(data["kext_coverage"].get("kcov_device"), "/dev/pishi")


class ConfigLintBoxTest(unittest.TestCase):
    """A config may omit workdir once box.json renders it per item; without a box
    overlay the missing workdir is still drift."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cfgdir = self.root / "config"
        self.cfgdir.mkdir()
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        # A valid-named config carrying no workdir (and no box fields).
        (self.cfgdir / "AppleSMC_260101_cov.cfg").write_text(json.dumps({
            "cover": True,
            "kext_coverage": {"kext_id": 2},
            "ring_buffer_size": 5,
            "kernel_obj": "/bkc/kernel",
            "enable_syscalls": ["syz_IOServiceOpen$AppleSMC_AppleSMCClient",
                                "syz_IOConnectCallMethod$AppleSMCClient_0"],
            "disable_syscalls": [],
        }, indent=4) + "\n")

    def tearDown(self):
        self._tmp.cleanup()

    def _write_box(self):
        (self.cfgdir / "box.json").write_text(json.dumps({
            "target": "darwin/arm64", "http": "127.0.0.1:56741", "syzkaller": "/syz",
            "procs": 1, "type": "none", "kernel_obj": "/bkc/kernel",
            "sandbox": "none", "reproduce": False,
            "kext_coverage": {"kcov_device": "/dev/pishi"},
        }) + "\n")

    def _run_lint(self):
        buf = io.StringIO()
        with mock.patch.object(fs, "CONFIG_DIR", self.cfgdir), \
             mock.patch.object(fs, "WORKDIR_ROOT", self.root / "workdir"), \
             mock.patch.object(fs, "EXEC_SCRATCH_BASE", self.scratch), \
             mock.patch.object(fs, "box_path", lambda: self.cfgdir / "box.json"), \
             mock.patch.object(fs, "KEXT_MAP_PATH", self.cfgdir / "absent.json"), \
             mock.patch.object(fs, "all_ids", lambda: []), \
             contextlib.redirect_stdout(buf):
            try:
                fs.cmd_lint()
                code = 0
            except SystemExit as e:
                code = e.code or 0
        return code, buf.getvalue()

    def test_missing_workdir_is_an_error_without_box_json(self):
        code, out = self._run_lint()
        self.assertEqual(code, 1)
        self.assertIn("name<->workdir mismatch", out)

    def test_missing_workdir_is_fine_with_box_json(self):
        self._write_box()
        code, out = self._run_lint()
        self.assertEqual(code, 0)

    def test_box_keys_in_config_are_an_info_note_naming_what_differs(self):
        self._write_box()
        # Give the config a box key that DIFFERS from box.json.
        p = self.cfgdir / "AppleSMC_260101_cov.cfg"
        d = json.loads(p.read_text())
        d["http"] = "127.0.0.1:9999"
        p.write_text(json.dumps(d, indent=4) + "\n")
        code, out = self._run_lint()
        self.assertEqual(code, 0)                     # carrying box keys is not an error
        self.assertIn("box keys in config", out)
        self.assertIn("box.json wins unless they differ: http", out)


class StripBoxTest(unittest.TestCase):
    """`config lint --strip-box` is a WRITER that removes the box.json-provided
    fields while keeping the whole-line '#' comments."""

    CFG_WITH_COMMENTS = (
        "{\n"
        "    # box identity\n"
        '    "target": "darwin/arm64",\n'
        '    "http": "127.0.0.1:56741",\n'
        '    "workdir": "/old/workdir",\n'
        '    "syzkaller": "/syz",\n'
        '    "procs": 1,\n'
        '    "type": "none",\n'
        '    "cover": true,\n'
        '    "kext_coverage": {\n'
        '        "kcov_device": "/dev/pishi",\n'
        '        "kext_id": 2,\n'
        '        "cover_log": "cover.log"\n'
        "    },\n"
        '    "ring_buffer_size": 5,\n'
        '    "sandbox": "none",\n'
        '    "reproduce": false,\n'
        "    # the grammar\n"
        '    "enable_syscalls": [\n'
        '        "syz_IOServiceOpen$AppleSMC_AppleSMCClient"\n'
        "    ],\n"
        '    "disable_syscalls": []\n'
        "}\n"
    )

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.cfgdir = Path(self._tmp.name) / "config"
        self.cfgdir.mkdir()
        self.cfg = self.cfgdir / "AppleSMC_260101_cov.cfg"
        self.cfg.write_text(self.CFG_WITH_COMMENTS)

    def tearDown(self):
        self._tmp.cleanup()

    def _write_box(self, http="127.0.0.1:56741"):
        (self.cfgdir / "box.json").write_text(json.dumps({
            "target": "darwin/arm64", "http": http, "syzkaller": "/syz",
            "procs": 1, "type": "none", "sandbox": "none", "reproduce": False,
            "kext_coverage": {"kcov_device": "/dev/pishi"},
        }) + "\n")

    def _strip(self, names=None, force=False):
        buf = io.StringIO()
        with mock.patch.object(fs, "CONFIG_DIR", self.cfgdir), \
             mock.patch.object(fs, "box_path", lambda: self.cfgdir / "box.json"), \
             contextlib.redirect_stdout(buf):
            fs.cmd_strip_box(names, force=force)
        return buf.getvalue()

    def test_removes_box_and_runtime_keys_and_keeps_comments(self):
        self._write_box()
        out = self._strip()
        text = self.cfg.read_text()
        # Comments survive, so the text path (not _save_config) was used.
        self.assertIn("# box identity", text)
        self.assertIn("# the grammar", text)
        # The result is still valid config with only the experiment fields left.
        data = fs.load_config(self.cfg)
        self.assertEqual(data, {
            "cover": True,
            "kext_coverage": {"kext_id": 2},
            "ring_buffer_size": 5,
            "enable_syscalls": ["syz_IOServiceOpen$AppleSMC_AppleSMCClient"],
            "disable_syscalls": [],
        })
        for k in ("target", "http", "workdir", "syzkaller", "kcov_device", "cover_log"):
            self.assertIn("removed", out)
            self.assertIn(k, out)

    def test_refuses_a_differing_value_without_force(self):
        self._write_box(http="127.0.0.1:9999")       # differs from the config's http
        before = self.cfg.read_text()
        out = self._strip()
        self.assertIn("refused", out)
        self.assertEqual(self.cfg.read_text(), before)   # untouched

    def test_force_strips_even_a_differing_value(self):
        self._write_box(http="127.0.0.1:9999")
        out = self._strip(force=True)
        self.assertIn("removed", out)
        data = fs.load_config(self.cfg)
        self.assertNotIn("http", data)

    def test_no_box_json_is_refused(self):
        with self.assertRaises(SystemExit):
            self._strip()


class DottedSessionIdTest(unittest.TestCase):
    """A campaign session id is '<campaign>.<item-id>' and its item id itself ends
    in '-N' (e.g. 'fde_eval.AppleFDEKeyStore_gram-1'). The dot and the suffix must
    survive id resolution, the state-file name, the exec scratch dir name, and the
    lint's parse of that name back to an id."""

    SID = "fde_eval.AppleFDEKeyStore_gram-1"

    def test_resolve_id_passes_a_dotted_id_through(self):
        self.assertEqual(fs.resolve_id(self.SID), self.SID)

    def test_resolve_id_from_a_cfg_path_keeps_the_dot(self):
        self.assertEqual(fs.resolve_id("config/%s.cfg" % self.SID), self.SID)

    def test_state_file_name_is_the_whole_id(self):
        self.assertTrue(str(fs.state_file(self.SID)).endswith("%s.json" % self.SID))

    def test_scratch_dir_name_round_trips(self):
        name = fs.exec_scratch(self.SID, 0).name
        self.assertEqual(name, "syz-exec-%s-0" % self.SID)
        # Only the trailing executor index is stripped; the item's own -1 stays.
        self.assertEqual(fs.scratch_sid(name), self.SID)
