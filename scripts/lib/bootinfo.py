"""When this machine last booted.

Two tools need it for different reasons. fuzz-session uses it to tell a pid
recorded before a panic-reboot from a live one. fuzz-campaign uses it to split
the interval since its last checkpoint at the reboot: what came before the boot
was the phase that was running (fuzzing or minimizing), what came after is the
cost of getting back up. Without that split, a crash discovered on the next boot
was charged as fuzzing right through the reboot.
"""

import re
import subprocess

_BOOT_EPOCH = None


def boot_epoch():
    """Seconds-since-epoch of the current boot (kern.boottime), or None.

    Cached: it does not change within a process's life, and the callers ask
    often. Note macOS derives it as wall clock minus uptime, so NTP corrections
    move it by a second or so; compare with slack, never for equality.
    """
    global _BOOT_EPOCH
    if _BOOT_EPOCH is None:
        try:
            out = subprocess.run(["sysctl", "-n", "kern.boottime"],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 text=True, timeout=5).stdout
            m = re.search(r"sec\s*=\s*(\d+)", out)
            _BOOT_EPOCH = int(m.group(1)) if m else False
        except (OSError, ValueError, subprocess.SubprocessError):
            _BOOT_EPOCH = False
    return _BOOT_EPOCH or None


_BOOT_UUID = None


def boot_uuid():
    """kern.bootsessionuuid: a fixed id of the current boot, or None. Cached.

    Unlike kern.boottime it does not move when the wall clock does. In a VM guest
    the uptime clock stops while the HOST sleeps and the wall clock catches up on
    wake, so kern.boottime jumps forward by the whole sleep -- 37.8 h on vm2652-2
    (01-03/12/2026). Every pid recorded on that boot then read as a previous
    boot's: a live syz-manager was reported dead, `stop` left it running, and it
    held the http port until the campaign halted.
    """
    global _BOOT_UUID
    if _BOOT_UUID is None:
        try:
            out = subprocess.run(["sysctl", "-n", "kern.bootsessionuuid"],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 text=True, timeout=5).stdout.strip()
            _BOOT_UUID = out or False
        except (OSError, subprocess.SubprocessError):
            _BOOT_UUID = False
    return _BOOT_UUID or None


# --- boot-failure state (Panic Medic) --------------------------------------------
# The PMU keeps boot-error counters across resets. iBoot reads them: enough failed
# boots in a row and the Mac comes up in recoveryOS with third-party kernel
# extensions off ("Panic Medic Boot"), which stops an unattended campaign until
# someone is at the keyboard. /usr/libexec/DumpPanic logs the counters and clears
# them about ten seconds into every boot, so they only build up when a panic
# lands before that. Both the counters and the NVRAM entries are readable by any
# user; the per-boot ResetCounter reports macOS writes are capped at 25 and its
# log lines age out within a day, which is why the driver keeps its own history.
PMU_COUNTERS = {"IOPMUBootErrorPanicCount": "panic", "IOPMUBootErrorFailCount": "fail",
                "IOPMUBootErrorStage": "stage"}
NVRAM_BOOT_VARS = ("panicmedic-timestamps", "panicmedic-auxkc-present",
                   "ignition-failure-boot", "ignition-failure-reason")


def pmu_boot_counters():
    """{"panic": n, "fail": n, "stage": n} as the PMU has them now, or None when
    they cannot be read (not this hardware, ioreg failed). Several nodes carry
    the properties; the largest value of each is what matters."""
    try:
        out = subprocess.run(["/usr/sbin/ioreg", "-r", "-k", "IOPMUBootErrorPanicCount",
                              "-d", "1", "-w0"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    found = {}
    for key, value in re.findall(r'"(IOPMUBootError\w+)"\s*=\s*(0x[0-9a-fA-F]+|\d+)', out or ""):
        name = PMU_COUNTERS.get(key)
        if name:
            found[name] = max(found.get(name, 0), int(value, 0))
    return found if len(found) == len(PMU_COUNTERS) else None


def _nvram_text(raw):
    """An `nvram -p` value as text: %xx escapes decoded, trailing NULs dropped."""
    out, i = bytearray(), 0
    while i < len(raw):
        if raw[i:i + 1] == b"%" and re.match(rb"[0-9a-fA-F]{2}", raw[i + 1:i + 3] or b""):
            out.append(int(raw[i + 1:i + 3], 16))
            i += 3
        else:
            out.append(raw[i])
            i += 1
    return bytes(out).rstrip(b"\0").decode("utf-8", "replace")


def nvram_boot_vars():
    """The NVRAM entries that record a failed boot, as {name: text}; {} when
    nvram cannot be read. Only the names in NVRAM_BOOT_VARS: the rest of NVRAM
    is none of a fuzzing log's business."""
    try:
        out = subprocess.run(["/usr/sbin/nvram", "-p"], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    found = {}
    for line in (out or b"").split(b"\n"):
        name, tab, value = line.partition(b"\t")
        if tab and name.decode("utf-8", "replace") in NVRAM_BOOT_VARS:
            found[name.decode()] = _nvram_text(value)
    return found
