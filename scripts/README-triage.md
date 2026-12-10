# Crash-minimization & triage

After the fuzzer finds a crash, this pipeline turns the ring buffer of crashing
programs into a **minimal, verified reproducer** and deduplicates every panic it
sees along the way. It is built for a bare-metal Darwin target that **reboots on
every crash**, so each stage is crash-safe and resumable across reboots.

Two ways to use it:

- **Automated** — `triage.py` drives the whole thing as a resumable state
  machine (recommended). Jump to [Automated](#automated-triagepy).
- **Manual** — run the `syz-ring-repro` stages yourself, one at a time. Jump to
  [Manual](#manual-syz-ring-repro-stages) to understand what each stage does.

The tools:

| tool | role |
|---|---|
| `bin/darwin_arm64/syz-ring-repro` | minimize a ring buffer to `culprit.syz` (`-crash-ring`, `-hang-ring`; or merge + `-minimize-*`) |
| `bin/darwin_arm64/syz-ring-repro -emit-json` | translate a `culprit.syz` into a `syscalls.json` list of names to disable |
| `scripts/crash_fingerprint.py` | fingerprint a panic report; dedup across reboots |
| `scripts/triage.py` | orchestrate the minimization across reboots (`CRASH_RING` by default), capturing panics |
| `scripts/fuzz-campaign.py exclude` | bench the culprit's syscall(s) in the crashed config |
| `scripts/fuzz-campaign.py include` | rotate benched syscalls back into the config (inverse of exclude) |

---

## The pipeline

A crash job runs one device stage, `CRASH_RING`: the ring pipeline described
under [Minimizing a hang](#minimizing-a-hang---target-hang) (steps 0-3 and the
prune), with a **panic** as the positive instead of a hang.

### Minimizing a crash (`CRASH_RING`, the default)

`triage.py new` without `--target-hang` or `--merge-pipeline` makes a crash job
whose one stage runs `syz-ring-repro -crash-ring <ring>` once per boot
(`tools/syz-ring-repro/ringhang.go`). It replaced the merge pipeline below for
crashes: on a real campaign that merged a 10-slot ring into one 272-call program
on 79 connections, and 33k probes over two hours (every subset of 1 to 3
connections) never once ran the full program, and never reproduced. What is
specific to a crash:

- The job works on a **copy of the ring** taken into the job dir at `new`
  (`<job>/ring_buffer/`, with the `executing` marker; `ring_source` records the
  original): the campaign hands it the session's live ring, which fuzzing
  overwrites as soon as it resumes. Only slots up to the program executing at the
  panic (`executing`, id=H) are used.
- A probe is **positive** when it panics the box, recovered on the next boot
  from the checkpoint, and, with `-target_sig`/`-confirm_cmd` (passed as for every
  crash job, see [Crash gating](#crash-gating-dont-minimize-toward-the-wrong-bug)),
  only when the panic report matches the target. Each positive is a reboot.
- The process cannot see which slot the panic hit, so before each program of a
  probe is handed to the executor its slot is fsync'd into the checkpoint
  (`attempting_unit`) and recovered with the crash (`crashed_at`). Step 0
  re-anchors on that slot when it is earlier than H, and a culprit is cut after
  it, exactly as with the slot a hang hit.
- Step 2 statically reduces the merged culprit slots (calls on unproduced or
  closed connections, double closes, as `-merge -static`; each drop logged) before
  the merged program is probed.
- A probe that **hangs** is another bug: `hang.syz` is saved, the stack captured
  and the box rebooted, which costs one reboot of the budget; the next launch
  records the subset as not reproducing (`other_hangs` in the stage checkpoint),
  so the search moves on. A hang never ends the job (no `MAX_HANGS`). A
  verification that hangs fails the verification.
- The job is bounded like a hang job, by `hang_max_reboots` (default
  `HANG_MAX_REBOOTS` = 30, `new --hang-max-reboots`), counting every reboot:
  panics, the verification, hangs. Past it the job ends `STUCK` `crash-budget`.

The answer is `ring_crash.json` (Kind `ring-crash`, the same fields as
`ring_hang.json` below): `no-repro` ends the job `STUCK` `no-repro`; `verified`
ends it `DONE` with `final_culprit.syz` and `bench_call`, the culprit's last
method/trap call, which is all the campaign benches; `unverified` ends it
`STUCK` `unverified` with the culprit kept as `crash_lead.syz`. The stage
checkpoints are `crash_slot_state.json`, `crash_merged_state.json` and
`crash_xcall_state.json` (merged program `crash_merged.syz`), marked
`crash_ring`: a crash job and a hang job never resume from each other's files,
even in one directory.

### The merge pipeline (`new --merge-pipeline`)

The old crash path, kept behind an option at job creation (stored in the job as
`merge_pipeline`; the campaign passes it when its `triage` block has
`"merge_pipeline": true`). Crash jobs created before `CRASH_RING` keep it too.

```
ring_buffer/            (N crashing programs from the fuzzer)
   │  merge + static reduce           syz-ring-repro -merge -static
   ▼
merged.syz              (one program, inert calls dropped)
   │  minimize connections            syz-ring-repro -minimize-conn
   ▼
culprit.syz             (minimal crashing set of IOKit connections)
   │  minimize method calls           syz-ring-repro -minimize-calls
   ▼
culprit.syz             (also minimal in IOConnectCallMethod calls) ✓ verified
```

If **no** connection subset reproduces, the job does not go on to the calls: there
is nothing to reduce. It replays the ring instead, exactly as fuzzed — every slot in
order, each as its own program (`syz-ring-repro -replay-ring`) — and stops
(`STUCK`). The replay's answer says whether the merge lost the bug (`ring-only`: the
ring crashes, the merged program does not) or nothing reproduces at all (`no-repro`).
If the call stage finds nothing, the verified connection culprit is the reproducer.

A subset over the executor's 64-call limit (`kMaxCalls`) cannot run: it is skipped
and never recorded as "no crash". A probe that hangs is saved as `hang.syz`; triage
captures the wedged executor's stack and (with `run --reboot-on-hang`, as the
campaign runs it) reboots. The third hang in a job ends it (`STUCK`, kind `hang`).

### Minimizing a hang (`--target-hang`)

A job made with `triage.py new ... --target-hang` (instead of `--target-sig`)
minimizes toward a **hang**, over the ring rather than the one program that
wedged: the program alone did not hang in any of a real campaign's hang triages,
because the wedge needs state the earlier programs left in the driver. The job
has one stage, `HANG_RING`, which runs `syz-ring-repro -hang-ring <ring>` once per
boot (`tools/syz-ring-repro/ringhang.go`). A **probe** there is an ordered list of
ring slots, run in ring order, each as its own program, all in ONE fresh executor
(a fresh executor per probe, not per slot); it is a positive when any program does
not return within `-prog_timeout` (20 s), and the slot that hung is recorded. A
positive is progress, not an obstacle: it is checkpointed, the stack captured, the
box rebooted, and the search continues past it on the next boot (never retried,
never counted toward the three hangs above). A probe that panics is a different
bug. Each probe's executor runs in a scratch dir of its own (under `-probe_dir`,
default the system temp dir), removed when the probe ends: the Darwin executor
leaves a `syzkaller.XXXXXX` dir in its cwd for every process it starts, ~15 per
probe.

The ring is every slot up to and including the hung one (`ring_buffer/executing`,
id=H); newer slots were queued behind it and never ran.

| step | what | checkpoint |
|---|---|---|
| 0 | replay the whole ring as one probe. Clean: the job ends `STUCK` `no-repro`. Hang: the slot that hung is the *anchor* (H, or an earlier slot, whose successors never ran) | `slot_state.json` |
| 1 | slot subsets that include the anchor, smallest first (k extra slots up to `-max_k`, fixed order, then ddmin); k=0 is the anchor alone. The culprit is cut after the slot its probe hung in | `slot_state.json` |
| 2 | merge the culprit slots into one program if it has at most 64 calls, probe it, and reduce its method calls (opens/closes kept). If the merged program does not hang (merging keeps connections alive across program boundaries) or does not fit, reduce method calls **across** the slots, which stay separate programs | `merged_state.json` / `xcall_state.json` |
| 3 | verify: the final culprit must hang again on its own, as the first probe after the reboot its last positive cost. Never answered from the cache | the stage's checkpoint |
| last | prune: remove, to a fixpoint, every non-method call that produces resources no remaining call references (any producer, not only opens; one referenced by a close stays). Pure dead code -- calls name handles by reference, so no remaining call changes connection -- hence no probe; if a kept call names a handle by literal value, nothing is removed. The verified program is kept as `culprit_unpruned.syz` | -- |

`ring_hang.json` holds the answer (`result`: `no-repro`, `verified`,
`unverified`), the `step` in progress, the slots with their program
hashes, and the `culprit` with its `format`: `syz` (one program) or `multi-slot`
(sections `#slot id=N slot_XXXX.syz`, each its own program, run in order in one
executor; as a whole the file also parses as one program, which names its syscalls
but does not reproduce). `bench_call` is the culprit's last method/trap call, the
one the campaign benches (in a 1-minimal culprit run in order, every call after
the one that blocks would have been removed, so the last call is the one that
hangs), with `async_calls` (which break that reasoning) and `after_bench` (closes
after it). `verified` ends the job `DONE`, `unverified` `STUCK` `unverified` with
the culprit as a lead. Each stage checkpoint carries the ring
hash in its identity, so a checkpoint from the old one-slot search or from another
ring is never reused; each also records the measured cost of a positive (timeout
plus reboot, `hang_ms`/`hang_probes`) beside the clean-probe cost, and the log
states the projected cost of a search before it starts.

Nothing is shared between jobs: each job's memo (the stage checkpoints) is what
survives its reboots. Within a job, the cross-slot stage does not re-run its full
set, which is exactly the slot culprit step 1 already saw hang. `ring_hang.json`
also records when the culprit was verified (`verified_at`, `verified_boot`) and its
call-name and method sequences (`calls`, `selectors`): what the campaign's
known-hangs list keeps (`README.md`).

The job is bounded by reboots, not hangs: after `hang_max_reboots` (`new
--hang-max-reboots`, default `HANG_MAX_REBOOTS` = 30) it ends `STUCK` `hang-budget`
with the smallest program it saw hang (`hangs/<n>.syz`). A typical ring costs 4
reboots: the ring, the slot culprit, the merged or cross-slot program, the
verification. The campaign starts these jobs itself for a program that wedges the
executor while fuzzing (see `README.md`). A `--target-hang` job created before
`HANG_RING` existed keeps the old path (the merged one-program stages with
`-target_hang`).

In the merge pipeline, each `-minimize-*` stage tests subsets on the device. A subset that reproduces
**panics the box and reboots it**, killing the driver; the stage checkpoints to
`conn_state.json` / `call_state.json` first, so on the next boot it resumes
exactly where it left off. The minimal culprit is re-run **alone on a fresh
boot** to confirm it reproduces in isolation before it is accepted.

---

## Automated (`triage.py`)

### 1. Author a job

```sh
scripts/triage.py new mybug \
    --ring    workdir/AppleJPEGDriver/<run>/ring_buffer \
    --kext-id 1
    # optional device flags, passed through to syz-ring-repro:
    #   --kcov-device /dev/pishi   --sandbox none   --max-k 3
    #   --executor <path>          --ringrepro <path>
    #   --from -1 --to 0           (ring range: oldest..newest)
```

This creates `triage/mybug/` for artifacts (with its copy of the ring,
`triage/mybug/ring_buffer/`) and `triage/.state/mybug.json` for state. The job
runs `CRASH_RING`; add `--merge-pipeline` for the old merge → minimize path.
Nothing runs on the device yet.

### 2. Run it

Each `run` advances the job as far as **one boot** allows, then exits (or is
killed by a reboot). Because a crashing subset reboots the box, you relaunch
after each reboot — either by hand:

```sh
scripts/triage.py run mybug      # repeat after every reboot until DONE
```

…or autonomously, with a launchd agent that relaunches it on every boot:

```sh
scripts/triage.py install mybug     # RunAtLoad → one relaunch per crash-reboot
scripts/triage.py uninstall mybug   # when done
```

### 3. Watch / collect

```sh
scripts/triage.py status mybug      # stage, final reproducer, crash ledger
scripts/triage.py list              # all jobs
```

When the job reaches **DONE**, the minimal reproducer is at
`triage/mybug/final_culprit.syz` (the merge pipeline's: `culprit.syz`) and every distinct panic seen is in
`triage/mybug/signatures.json` (reports archived under `triage/mybug/reports/`).

### What it captures at every crash

On each launch, before advancing, `triage.py` scans the panic dirs for reports
newer than its watermark, fingerprints each, and dedups them:

- the **first** panic fixes the job's **target signature** (the bug being
  minimized);
- a later panic with the **same** signature is expected (recorded as `known`);
- a panic with a **different** signature is **flagged** — minimization tripped a
  *second* bug, which you should know about before trusting the reproducer.

---

## Manual (`syz-ring-repro` stages)

Run the stages yourself when you want to inspect intermediate output. Paths
default next to the program file; override with `-state` / `-culprit`.

```sh
RR="bin/darwin_arm64/syz-ring-repro -executor bin/darwin_arm64/syz-executor -kext_id 1"
D=workdir/AppleJPEGDriver/<run>

# 1. Merge the ring buffer into one program, dropping IOKit-inert calls.
#    Offline (no device, no reboot).
$RR -merge $D/merged.syz -static $D/ring_buffer

# 2. Minimize to the smallest crashing set of connections. On device; reboots
#    on each crash. Re-run after every reboot until it completes — it resumes
#    from $D/conn_state.json and writes $D/culprit.syz.
$RR -minimize-conn $D/merged.syz

# 3. Minimize the method calls (keeps every open/close). On device; same
#    resume-after-reboot loop. Point it at the connection-minimized culprit.
$RR -minimize-calls $D/culprit.syz
```

### Peek at the current best culprit mid-run (offline)

While a `-minimize-*` stage is between reboots, you can materialize the smallest
crashing subset found so far without touching the device:

```sh
$RR -emit-culprit -state $D/conn_state.json -culprit $D/candidate.syz $D/merged.syz
#   exit 0 = a candidate was written · exit 1 = no crashing subset recorded yet
```

The state file stores only bitmasks, so the **program file is still required**
(it resolves a mask back into calls). Use the same program the stage ran on.

### Crash gating (don't minimize toward the wrong bug)

The minimizer's crash signal is **reboot-as-crash**: a subset that panics the box
is recovered as a repro on the next boot. On its own that counts *any* reboot —
so a *second* bug that fires during a probe would be misattributed to that subset
and the search would minimize toward the wrong crash.

Gating fixes this. Give `syz-ring-repro` the target signature and a confirm
command; after each reboot it checks whether a fresh panic report actually
fingerprints to the target before counting it:

```sh
$RR -minimize-conn \
    -target_sig <sig> \
    -confirm_cmd "python3 scripts/crash_fingerprint.py match-since --dir /Library/Logs/DiagnosticReports" \
    $D/merged.syz
```

`syz-ring-repro` appends `<target_sig> <since_epoch>` and reads the verdict:
`match`/`none` count as the target crash (a genuine repro whose report we can't
read is never dropped); `other <sig>` means a **different** bug rebooted, so that
subset is recorded as a non-repro instead — and its program is saved as
`other_<sig>.syz` next to the culprit, since it is the best evidence there is for
that other bug (the ring replay does the same with the slot it was running).
Unset `-target_sig` = original
behavior (any reboot counts). `triage.py` and the campaign coordinator pass these
flags automatically once the target signature is known — the coordinator pins it
up front (`--target-sig`), so gating is active from the first subset.

### Bench the culprit's syscall, then rotate it back

This is **not** permanent suppression. When one syscall is crash-dominating, you
bench it (`exclude`) so coverage on the rest can build; once that coverage
plateaus you rotate it back in (`include`) and bench the next one. Two steps:

- **Translate** — `syz-ring-repro -emit-json` reads the culprit and writes a
  `syscalls.json` list of the surviving `IOConnectCallMethod` names to disable
  (an offline mode next to `-emit-culprit`; runs nothing on device). It lists
  *names*: a per-selector variant (`...UserClient_5`) is disabled exactly, while
  the generic variant (`...$AppleJPEGDriver`, whose selector is a fuzzable
  argument) can only be disabled wholesale — it warns when that happens.
- **Apply** — `fuzz-campaign.py exclude` / `include` own the *strategy* (which
  config, when, how to resume) and edit `disable_syscalls`.

```sh
# bench the culprit's syscall so fuzzing can proceed on the rest:
scripts/fuzz-campaign.py exclude <campaign> $D/culprit.syz [--config <cfg>] [--dry-run]
#   runs syz-ring-repro -emit-json, then adds each name to disable_syscalls
#   (no recompile). Exit 0. A generic call is disabled wholesale, with a warning.

# rotate benched syscalls back in once their absence has paid off:
scripts/fuzz-campaign.py include <campaign> <syscall...>   [--config <cfg>] [--dry-run]
scripts/fuzz-campaign.py include <campaign> --all          # un-bench everything
```

To just produce the list without touching a config, run the mode directly:
`bin/darwin_arm64/syz-ring-repro -emit-json $D/culprit.syz` (writes `$D/syscalls.json`).
`-emit-json` also composes onto a minimize stage, so one command minimizes **and**
translates — it emits the list the moment the culprit is written:

```sh
$RR -minimize-calls -emit-json $D/culprit.syz   # → culprit.syz + syscalls.json
```

`disable_syscalls` is applied by syz-manager *after* `enable_syscalls` and
subtracts, so a name added there is benched whether the config enabled it by
name or via a `*` glob.

### Autonomous: the campaign drives the whole loop

`fuzz-campaign.py` ties the stages together so the pipeline runs hands-off across
reboots. It is a two-phase machine — **fuzzing** and **triaging** — both durable
via its single launchd agent (one relaunch per crash-reboot):

```
fuzzing ──crash──▶ fingerprint the panic
                     │ already-benched signature → resume fuzzing (same config)
                     │ new signature ▼
                  triaging ─── drive triage.py across reboots ──▶ culprit.syz
                     │  bench it: CRASH_RING → its last call (bench_call), verified;
                     │            merge pipeline → -emit-json → exclude
                     │  record the signature so it is never re-triaged
                     ▼
                  resume fuzzing
```

On a new bug the campaign pauses fuzzing, stands up a triage job from the
session's ring buffer, and on each boot advances it (`triage.py run
--reboot-on-hang`) until DONE or STUCK; then it benches what the outcome allows
in the crashed config and resumes (see "When triage gets STUCK" in
`fuzz-run-setup.md` for each kind). A `CRASH_RING` job that ends `DONE` benches
only its culprit's LAST method/trap call (`bench_call`), as a VERIFIED single
selector under the signature, the way a verified hang is benched: in a 1-minimal
culprit run in order, every call after the one that panics would have been
removed, and the calls before it set up state and carry the coverage. Its
`unverified`, `no-repro` and `crash-budget` endings bench nothing and mark the
signature *exhausted*: after `tolerate_budget` (4) recurrences, the last
method/trap call of the program executing at the panic (the ring's `executing`
marker; the newest slot without one) is benched as an UNVERIFIED lead. Only a
merge-pipeline job benches every selector of its culprit via `-emit-json`. If the budget runs out meanwhile, the job is
finished before the campaign moves on. If triage can't finish within
`triage_max_boots` advances, or a hang needs a reboot the box cannot do itself,
the campaign halts with a reason for a human to look.

Crash benches are not permanent: they go on **probation**. Once the item has
had no new coverage (from `cover.log` and the archived `results/cover-*.log`)
for max(30 min, 2 x the gap between its last two coverage increases), counted
from the later of that last increase and the bench, the crash bench is lifted
and the session restarts with its call back in. If the same signature panics
again it is re-benched at once, without triage, and the timer restarts.
Hang benches (`hang:<id>`, `hang-known:<id>`) stay permanent. Set
`"crash_probation": false` in the campaign's `defaults` for permanent crash
benches. `status` shows the phase:

```sh
scripts/fuzz-campaign.py status <campaign>   # phase, triage job, benched sigs
```

Before a run, pre-flight it — this checks the built binaries, the config, the
panic dirs, and the optional triage flags, so you don't discover a gap only after
the first crash:

```sh
scripts/fuzz-campaign.py doctor <campaign>   # exit 0 if nothing fatal, 1 on FAIL
```

To run it truly hands-off across reboots, install it as a **LaunchDaemon**
(system domain, `/Library/LaunchDaemons`) — it runs at every boot as root with no
user logged in, which a self-rebooting crash box needs:

```sh
sudo scripts/fuzz-campaign.py install   <campaign>   # RunAtLoad; survives reboots
sudo scripts/fuzz-campaign.py uninstall <campaign>   # stop now + never restart
```

This is the **only** launchd job to install — the coordinator drives `triage.py`
itself as a subprocess, so do **not** also `triage.py install` (that would
double-drive the box). The daemon runs with a minimal `PATH`, so it uses the
**built** `bin/darwin_arm64/syz-ring-repro` (run `make target` first); install
refuses if it's missing. Logs land in `campaigns/.state/<campaign>.launchd.log`.

**Stopping it:** `uninstall` (sudo) boots out the running daemon *and* removes the
plist, so it will not restart — including on the next reboot. `halt` is a softer
pause: it flags the campaign halted (the daemon self-exits within a poll and
idles on future boots) but leaves it installed, ready for `resume`.

Triage device flags (executor, ringrepro, kcov_device, kext_id, sandbox, max_k)
come from an optional `"triage": { … }` object in the campaign definition JSON;
omit it and triage uses its own defaults. **Rotation** (`include` a benched
syscall back once coverage plateaus) is still manual — plateau detection is not
wired yet.

### Fingerprint a panic by hand

```sh
scripts/crash_fingerprint.py print   /Library/Logs/DiagnosticReports/*.panic
scripts/crash_fingerprint.py classify --store sig.json <report>   # exit 0 iff new bug
```

---

## Files a job produces

Under `triage/<name>/`:

| file | what |
|---|---|
| `ring_buffer/` | `CRASH_RING`: the job's copy of the ring, with the `executing` marker |
| `ring_crash.json` / `crash_slot_state.json` / `crash_merged_state.json` / `crash_xcall_state.json` / `crash_merged.syz` | `CRASH_RING`: the answer and step, the three stage checkpoints, the merged (statically reduced) culprit slots |
| `final_culprit.syz` / `crash_lead.syz` | `CRASH_RING`: the verified culprit / the unverified one |
| `merged.syz` | merge pipeline: ring buffer merged + statically reduced |
| `conn_state.json` / `call_state.json` | per-stage crash-safe checkpoints (bitmasks) |
| `culprit.syz` | the minimal, verified reproducer |
| `conn_culprit.syz` / `final_culprit.syz` | each stage's result, kept under its own name |
| `call_lead.syz` | the call stage's unverified candidate, when only the connection culprit verified |
| `replay_state.json` / `ring/` / `ring.syz` | the ring replay's checkpoint; the preserved ring when it crashed, and its concatenation (for naming syscalls only) |
| `hang.syz` / `hang_culprit.syz` / `hangs/<n>/` | the last program that hung; the one kept when the job ended on hangs; the stacks `diagnose-hang` captured |
| `hangs/<n>.syz` | `--target-hang` jobs: each program that hung (the smallest is the `hang-budget` result); a multi-slot file when the probe ran several |
| `ring_hang.json` / `slot_state.json` / `merged_state.json` / `xcall_state.json` / `merged.syz` | `HANG_RING`: the answer and step, and the three stage checkpoints; the merged culprit slots |
| `final_culprit.syz` / `hang_lead.syz` | `HANG_RING`: the verified culprit / the unverified one (dead producers pruned) |
| `culprit_unpruned.syz` | `HANG_RING`: the culprit as verified, before pruning, when pruning removed something |
| `syscalls.json` | list of syscall names to disable, from the culprit (`-emit-json`) |
| `signatures.json` | dedup ledger: one entry per distinct panic signature |
| `reports/` | archived panic reports |

Job state (stage, artifact paths, panic watermark, incident log) lives in
`triage/.state/<name>.json`.

---

## How dedup survives KASLR

A panic report's raw backtrace addresses move every boot, so they can't be
compared directly. `crash_fingerprint.py` builds the signature from:

1. the **panic title**, with addresses and volatile counts scrubbed (e.g. a
   watchdog's "in 91 seconds (998 checkins)" → "in N seconds (N checkins)");
2. the **crashing kext** (first entry under "Kernel Extensions in backtrace:");
3. the **de-slid backtrace** — each frame attributed to a listed module's
   runtime range (kernel text, or a named kext) and expressed as
   `module+0xoffset`. A frame that lands in no module range (a stack/garbage
   value that would otherwise vary with KASLR) collapses to a bare `?`.

Same bug → same signature across reboots and sessions; different bugs differ.
```
