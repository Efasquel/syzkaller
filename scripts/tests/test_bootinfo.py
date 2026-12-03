#!/usr/bin/env python3
"""Tests for lib/bootinfo's boot-failure readers (Panic Medic)."""

import types
import unittest
from unittest import mock

from lib import bootinfo


def _run(stdout):
    return mock.patch.object(bootinfo.subprocess, "run",
                             lambda *a, **k: types.SimpleNamespace(stdout=stdout, returncode=0))


IOREG = """+-o AppleDialogSPMIPMU  <class AppleDialogSPMIPMU, id 0x100000434>
    {
      "IOPMUBootErrorStage" = 0
      "IOPMUBootErrorFailCount" = 1
      "IOPMUBootErrorClear" = 0
      "IOPMUBootErrorPanicCount" = 2
    }
+-o AppleDialogSPMIPMU  <class AppleDialogSPMIPMU, id 0x100000435>
    {
      "IOPMUBootErrorStage" = 0x3
      "IOPMUBootErrorFailCount" = 0
      "IOPMUBootErrorPanicCount" = 0
    }
"""


class BootUuidTest(unittest.TestCase):
    def setUp(self):
        bootinfo._BOOT_UUID = None          # the value is cached per process
        self.addCleanup(setattr, bootinfo, "_BOOT_UUID", None)

    def test_reads_the_boot_session_uuid(self):
        with _run("959709F6-C8CA-49B2-8CE5-DD2B3EFE962C\n"):
            self.assertEqual(bootinfo.boot_uuid(), "959709F6-C8CA-49B2-8CE5-DD2B3EFE962C")

    def test_a_system_without_it_reads_as_unknown(self):
        with _run(""):
            self.assertIsNone(bootinfo.boot_uuid())


class PmuCountersTest(unittest.TestCase):
    def test_the_largest_value_of_each_counter_is_reported(self):
        with _run(IOREG):
            self.assertEqual(bootinfo.pmu_boot_counters(), {"panic": 2, "fail": 1, "stage": 3})

    def test_hardware_without_the_counters_reads_as_unknown_not_zero(self):
        """Zero would say 'no failed boots'; None says 'cannot tell'."""
        with _run(""):
            self.assertIsNone(bootinfo.pmu_boot_counters())
        with _run('"IOPMUBootErrorPanicCount" = 0\n'):               # only one of the three
            self.assertIsNone(bootinfo.pmu_boot_counters())

    def test_a_failing_ioreg_is_unknown(self):
        def boom(*a, **k):
            raise OSError("no ioreg")
        with mock.patch.object(bootinfo.subprocess, "run", boom):
            self.assertIsNone(bootinfo.pmu_boot_counters())


class NvramTest(unittest.TestCase):
    def test_only_the_boot_failure_entries_are_read_and_decoded(self):
        out = (b"boot-args\t-v\n"
               b"ignition-failure-reason\tfailed to load trust cache: cryptex = os: 89%00%00%00\n"
               b"ignition-failure-boot\tlocal%00%00\n"
               b"panicmedic-timestamps\t0:65f83ed8d1096\n"
               b"BluetoothInfo\t%02%0cMX Master\n")
        with _run(out):
            self.assertEqual(bootinfo.nvram_boot_vars(), {
                "ignition-failure-reason": "failed to load trust cache: cryptex = os: 89",
                "ignition-failure-boot": "local",
                "panicmedic-timestamps": "0:65f83ed8d1096"})

    def test_a_failing_nvram_is_empty(self):
        def boom(*a, **k):
            raise OSError("no nvram")
        with mock.patch.object(bootinfo.subprocess, "run", boom):
            self.assertEqual(bootinfo.nvram_boot_vars(), {})


if __name__ == "__main__":
    unittest.main()
