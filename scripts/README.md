# Run a campaign

Last updated: 09/09/2026

This document aims at providing all commands useful to run a campaign. For a map
of every script and library in this directory, see [docs/OVERVIEW.md](docs/OVERVIEW.md).

## Create a campaign

1. Create it. Configs are fuzzed in the order given.

        $ python3 scripts/fuzz-campaign.py new fde_2h \
            config/AppleFDEKeyStore_260908_cov_gram.cfg \
            config/AppleFDEKeyStore_260908_cov_gramsel.cfg \
            --budget-hours 1 --budget-clock real

   **`--budget-hours` is charged per config, not per campaign.** Two configs at
   `1` is a two-hour campaign. `new` echoes the arithmetic back — read that line
   rather than assuming:

        2 config(s), 1.0h EACH on the real clock = 2.0h total

   **Do not pass `--kext-id` or `--kcov-device`.** `new` already reads them from
   each config's `kext_coverage`, and when a crash fires triage re-reads them
   from the config that was running, so a campaign-level value is overridden
   anyway. They exist only as a fallback for a config with no `kext_coverage`
   block. Same for `executor_name`.

   Pick the clock for what you actually want to bound:

   | `--budget-clock` | charges | use when |
   |---|---|---|
   | `real` | elapsed time, including startup, halts, reboots and downtime | you want a window — start at 2pm, stopped by 4pm |
   | `wall` (default) | startup + fuzzing + minimization + reboot overhead | you want N hours of *machine time* per config |
   | `fuzz` | from each run's first executed program to its end | you want N hours of *fuzzing*, however long startup or triage takes |

   `real` is the only one that keeps running while the campaign does not, so it
   is the only one that can express a deadline. Note it charges downtime: if a
   panic-reboot takes 20 minutes, that is 20 minutes of the window. It also
   charges startup: a 1h config stops 1h after it started, however long the
   grammar compile took. `status` shows that startup on its own `preparing` line.

2. Publish the runtime tree. The build tree is `0700`, so the `fuzz` user cannot
   read it; this copies the scripts, binaries and configs into
   `/Users/Shared/fuzz-run` and repoints the configs' absolute paths. **Re-run
   after every rebuild** — it is safe mid-campaign and preserves the quarantine
   decisions already in the published configs.

        $ ./scripts/sync-fuzz-run.sh

3. Pre-flight **as the fuzz user**. Its permission checks only mean anything when
   run as the user launchd will run the campaign as. `cd` out of the repo first:
   `sudo -u fuzz` inherits your cwd and `fuzz` cannot `getcwd()` inside it.

        $ cd /Users/Shared/fuzz-run
        $ sudo -u fuzz /usr/bin/python3 scripts/fuzz-campaign.py doctor fde_2h

4. Queue it. The box runs one campaign at a time, from `campaigns/queue.json`,
   driven by one agent for the whole box. Install that agent once; it has
   `RunAtLoad`, so the box resumes by itself after each panic-reboot (with
   auto-login as `fuzz`), and it starts the next queued campaign when one ends.

        $ sudo /usr/bin/python3 scripts/fuzz-campaign.py install --box --agent --user fuzz   # once
        $ /usr/bin/python3 scripts/fuzz-campaign.py queue add fde_2h
        $ /usr/bin/python3 scripts/fuzz-campaign.py queue ls

   `halt <name>` ends a campaign and the box moves on; `resume <name>` puts it
   back at the front. The box stops instead -- and waits for you -- on a brake,
   low disk, a crash loop or managers that will not start, since the next
   campaign would hit those too; after fixing it, `resume <name>` and restart
   the agent: `sudo launchctl kickstart -k gui/$(id -u fuzz)/com.fuzz-campaign.box.runner`.

   **Fresh boot (opt-in).** `new … --fresh-boot` makes the box reboot before the
   campaign's first start, so it begins on a boot nothing else has run on;
   after the reboot, auto-login relaunches the agent and the campaign starts.
   It only applies to a campaign that has never started (one resuming after a
   panic is already on a fresh boot), and the box first waits until nothing
   else holds `/dev/pishi` -- a campaign, `syz-gramcov`, `syz-execprog` --
   since the reboot would kill it. It needs the runner's user to reboot with no
   password; without that the campaign starts on the current boot and the log
   says why. `doctor` checks it.

        # /etc/sudoers.d/fuzz (edit with `sudo visudo -f /etc/sudoers.d/fuzz`)
        fuzz ALL=(root) NOPASSWD: /sbin/shutdown -r now

   A reboot closes every session on the Mac, yours included; only fuzz comes
   back by itself (auto-login). So only use it for campaigns queued while you
   are not working on the box. `--no-fresh-boot` turns it off on a `--copy`.

5. Watch it.

        $ /usr/bin/python3 scripts/fuzz-campaign.py status          # the box: queue + current campaign
        $ /usr/bin/python3 scripts/fuzz-campaign.py status fde_2h
        $ /usr/bin/python3 scripts/fuzz-campaign.py list

   To take the box out of service, remove its agent:

        $ sudo /usr/bin/python3 scripts/fuzz-campaign.py uninstall --box --user fuzz

   (A campaign can still get an agent of its own, `install <name> --agent --user
   fuzz`, but never alongside the box agent: two jobs fight over `/dev/pishi`.)

## Worth knowing

- **A config that sets no `executor_name`** will silently fuzz nothing if its
  driver gates the user client on `p_comm` — every `IOServiceOpen` fails and
  every later call is inert. `new` warns about this. It cost campaign
  `drivers_260902` 25,461 minimization probes across four Bluetooth jobs.
- **Budget spent ≠ time executing programs.** Even on the `fuzz` clock the
  manager also starts up, triages the corpus and waits on RPC; a measured run
  was 56% execution. For the real figure use `runstats.py show`, which reads
  syz-manager's own counter.
- **A program stuck in the kernel needs a reboot.** Its executor cannot be
  killed and holds `/dev/pishi`, so no manager can start. Before starting or
  resuming an item the driver looks for leftover executors (only when no
  manager, `syz-gramcov` or `syz-execprog` is running), kills them, and gives
  them 20 seconds. If one survives, it saves the stack (`<item>/hangs/<time>/`,
  from `fuzz-session.py diagnose-hang`), reboots, and carries on after the
  boot, without charging the next item's clock. It needs the same sudoers rule
  as fresh boot; without it the campaign halts (`HALTED/DEVICE`) and the reason
  says what to do. To make a campaign halt instead of rebooting -- when you run
  one by hand on a machine you are working on -- set
  `"limits": {"reboot_on_held_device": false}` in its `campaign.json`.
- **A program that wedges the executor while fuzzing is minimized, not just
  benched.** The campaign reads the program from `ring_buffer/executing`,
  copies the ring up to it, starts a hang triage over that ring
  (`triage.py --target-hang`, see `README-triage.md`: the hang usually needs
  what earlier programs left behind), reboots to free the device, and benches
  only the call that hangs, under `hang:<sha1 of the program>`: the verified
  culprit's LAST call, as one HARD selector (every call after the blocking one
  would have been minimized away; the earlier calls only set up state and carry
  most of the coverage, so they stay enabled). In `create; set_value(9); create`
  that is `set_value(9)`, not `create`. A culprit with `(async)` calls is
  benched the same way, with a warning. A later hang whose culprit ends in
  another call benches that one in turn. It costs
  about 4 reboots (at most 30), plus the one that frees the device. Each program is
  triaged once; each item gets `max_hang_triages` (3) triages that end
  without a verified culprit (a verified one does not count: it benches its
  hang for good). **A hang
  without a verified culprit benches nothing**: past the cap, when triage
  cannot start, or when it ends unverified, out of reboots or with no repro,
  the hang may be a probe error or a culprit the ring no longer holds, and
  benching it would disable calls on no proof. The same goes for a crash
  triage whose search kept hanging. `bench_hung_programs: true` restores the
  old stopgap (the smallest program seen to hang, else the whole program, as
  an unverified lead).
- **Verified hang culprits carry across campaigns.** A hang triage that ends
  verified adds its culprit to `bugs/known_hangs.json` (beside the bug
  inventory, which outlives campaigns for the same reason; the pruned program
  is copied to `bugs/known_hangs/<id>.syz`). An entry holds the kext, the
  culprit's syscall set, call sequence and selector sequence, its `bench_call`,
  when and on which boot it was verified, an async warning flag, and every
  campaign/item/job that found it; the same culprit found again (same
  `bench_call` and call sequence) adds a source instead of an entry. Before an
  item starts fuzzing, every known hang whose `bench_call` the item's config
  enables is benched as a verified HARD selector under `hang-known:<id>`, logged
  in `campaign.log`, listed by `quarantine` and counted in `status` ("known
  hangs"). A campaign opts out with `"reuse_known_hangs": false` in its
  `defaults` (`new --no-reuse-known-hangs`); it is on by default, unlike
  `reuse_known_culprits`, because every hang costs a reboot. Matching a new
  hang's programs against stored ones is not done: the fuzzer reaches the same
  bug through different bytes.
- **Failed boots are counted, and too many send the Mac to Recovery.** The
  power-management chip counts failed boots across resets; past a threshold
  the Mac comes up in recoveryOS with third-party kernel extensions off
  ("Panic Medic Boot"), and nothing restarts the campaign there. macOS clears
  the count about ten seconds into each boot, so it only builds up when a panic
  lands before that. At every start the driver waits for the count to read
  zero (`boot_settle_seconds`, 60) before touching the device, and halts
  (`HALTED/BOOT`) when a boot begins with `boot_fail_limit` (2) failed boots
  in a row. Every boot is recorded in `run/boot-history.jsonl` -- counters,
  the NVRAM entries a failed boot leaves, the newest panic report -- because
  macOS keeps its own record for a day at most. If the Mac does land in
  Recovery, that file shows the boots that led there.
- **Crashes pause fuzzing.** The campaign stands up a triage job, minimizes to a
  reproducer, and quarantine benches the offending syscall so fuzzing can
  continue. See [README-triage.md](README-triage.md).
- First-time setup of the `fuzz` user and its tree is in
  [fuzz-run-setup.md](fuzz-run-setup.md).
