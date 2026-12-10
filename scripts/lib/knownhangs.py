"""The known-hangs list: verified hang culprits carried across campaigns.

A hang triage that ends VERIFIED has proved that one call -- the culprit's last
call, its bench_call -- wedges the driver. That is true of the driver, not of
the campaign that found it, so it is recorded here and benched at the start of
every later item that enables the call (fuzz-campaign.py apply_known_hangs,
opt-out `reuse_known_hangs: false`). Matching a new hang's ring against stored
programs does not work: the fuzzer reaches the same bug through different bytes
every time. Carrying the verdict does.

The file lives beside the bug inventory, <tree>/bugs/known_hangs.json, for the
same reason the inventory does (see BUGS_DIR in fuzz-campaign.py): it outlives
any one campaign and is per fuzz-run tree. Each culprit program is copied next
to it, <tree>/bugs/known_hangs/<id>.syz, so deleting a campaign does not take
the evidence with it.

Format:

    {"version": 1,
     "hangs": {
       "<id>": {
         "id": "<id>",                 # sha1(bench_call + call sequence)[:12]
         "kext": "IOSurface",          # fuzzed kext (first seen); "kexts" lists all
         "kexts": ["IOSurface"],
         "syscalls": [...],            # the culprit's distinct call names, sorted
         "bench_call": "syz_IOConnectCallMethod$IOSurfaceRootUserClient_2",
         "calls": [...],               # the culprit's call-name sequence
         "selectors": [...],           # its method/trap calls, in order
         "program": "<tree>/bugs/known_hangs/<id>.syz",   # pruned culprit
         "format": "syz" | "multi-slot",
         "async": false, "async_calls": [],
         "verified_at": 1.7e9, "verified_boot": 1.7e9,
         "first_seen": "<iso>", "last_seen": "<iso>", "count": 1,
         "sources": [{"campaign": ..., "item": ..., "config": ..., "job": ...,
                      "at": "<iso>"}]}}}

Entries are deduplicated on (bench_call, call sequence): the same culprit found
again adds a source and bumps count. Writes are a read-modify-write under an
exclusive flock on <file>.lock, written atomically.
"""
import fcntl
import fnmatch
import hashlib
import json
import os
import re
import shutil
from pathlib import Path

VERSION = 1

_CALL = re.compile(r"^\s*(?:r\d+\s*=\s*)?([\w$]+)\(")
_ASYNC = re.compile(r"\)\s*\([^()]*\basync\b[^()]*\)\s*$")
_CONNECT = re.compile(r"^syz_IOConnect(?:Call\w*Method|Trap\d+|SetCFProperties)")


def parse_calls(text):
    """(calls, selectors, async_calls) of a .syz or multi-slot program text."""
    calls, selectors, async_calls = [], [], []
    for ln in text.splitlines():
        if ln.lstrip().startswith("#"):
            continue
        m = _CALL.match(ln)
        if not m:
            continue
        name = m.group(1)
        if _ASYNC.search(ln):
            async_calls.append("%s #%d" % (name, len(calls)))
        calls.append(name)
        if _CONNECT.match(name):
            selectors.append(name)
    return calls, selectors, async_calls


def hang_id(bench_call, calls):
    return hashlib.sha1(("%s\n%s" % (bench_call, "\n".join(calls))).encode()).hexdigest()[:12]


def load(path):
    try:
        with open(path) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    if not isinstance(d.get("hangs"), dict):
        d["hangs"] = {}
    d.setdefault("version", VERSION)
    return d


def _write(path, d):
    path = Path(path)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w") as f:
        json.dump(d, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def record(path, program, bench_call, calls=None, selectors=None, async_calls=None,
           kext=None, fmt=None, verified_at=None, verified_boot=None, source=None, now=None):
    """Add or update the entry for a verified culprit. Returns (id, new).

    calls/selectors/async_calls default to what the program file says."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = Path(program).read_text()
    pc, ps, pa = parse_calls(text)
    calls = list(calls or pc)
    selectors = list(selectors or ps)
    async_calls = list(async_calls if async_calls is not None else pa)
    hid = hang_id(bench_call, calls)
    with open(str(path) + ".lock", "a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        d = load(path)
        e = d["hangs"].get(hid)
        new = e is None
        if new:
            keep = path.parent / "known_hangs" / ("%s.syz" % hid)
            keep.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(program, keep)
            e = d["hangs"][hid] = {
                "id": hid, "kext": kext, "kexts": [kext] if kext else [],
                "syscalls": sorted(set(calls)), "bench_call": bench_call,
                "calls": calls, "selectors": selectors, "program": str(keep),
                "format": fmt or ("multi-slot" if "\n#slot " in "\n" + text else "syz"),
                "async": bool(async_calls), "async_calls": async_calls,
                "first_seen": now, "count": 0, "sources": []}
        if kext and kext not in e["kexts"]:
            e["kexts"].append(kext)
        e["count"] = e.get("count", 0) + 1
        e["last_seen"] = now
        if verified_at:
            e["verified_at"], e["verified_boot"] = verified_at, verified_boot
        if source and source not in e["sources"]:
            e["sources"].append(source)
        _write(path, d)
    return hid, new


def enabled(conf, name):
    """Whether config `conf` enables syscall `name` (exact or glob in
    enable_syscalls; an empty list enables everything, as in syz-manager) and
    does not exclude it in its authored disable_syscalls."""
    pats = conf.get("enable_syscalls") or []
    if pats and not any(fnmatch.fnmatchcase(name, p) for p in pats):
        return False
    return not any(fnmatch.fnmatchcase(name, p) for p in conf.get("disable_syscalls") or [])


def applicable(d, conf):
    """The entries whose bench_call the config enables, oldest first."""
    out = [e for e in d.get("hangs", {}).values()
           if e.get("bench_call") and enabled(conf, e["bench_call"])]
    return sorted(out, key=lambda e: (e.get("first_seen") or "", e["id"]))
