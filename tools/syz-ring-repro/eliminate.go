// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// On-device execution loop for connection-elimination. The pure logic lives in
// connection.go (grouping), search.go (strategy) and ddmin.go (halving,
// checkpoint); this file drives them against the real executor (sequence.go).
//
// It supplies the one thing those cannot: a predicate that answers "does this
// subset of connections reproduce the crash?" on a machine the crash reboots.
// The answer is read from the process's own survival. A subset that does not
// reproduce returns in-process, so a single boot clears many of them. A subset
// that does reproduce panics the kernel and kills this process mid-probe — so
// the pending mask is fsync'd to the checkpoint *before* the run, and on the
// next boot loadDdState recovers it as a crash. The search is deterministic, so
// re-running replays every decided probe instantly and continues from there.
// The campaign driver only has to relaunch this command after a reboot.

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/prog"
)

// seqItem is one program of a probe. A probe runs its items in order, each as
// its own program, in one executor session (sequence.go).
type seqItem struct {
	// unit is what a hang in this program is attributed to, recorded in
	// ddState.HungAt (or, for a panic under -crash-ring, ddState.CrashedAt): the
	// ring slot index for the ring stages (ringhang.go), 0 for a one-program
	// probe.
	unit int
	// name labels the program in logs and multi-slot files, e.g.
	// "id=12 slot_0003.syz"; empty for a one-program probe.
	name string
	p    *prog.Prog
}

// reduction describes a family of subprograms of p indexed by a bitmask over n
// units — bit i keeps unit i. Connection-minimization and call-minimization are
// two instances; everything below (the crash-safe search, the checkpoint, and
// the isolation re-check) is identical for both and lives in minimize.
type reduction struct {
	label    string                       // singular noun for logs: "connection", "call"
	n        int                          // number of reducible units (mask width)
	extract  func(mask uint64) *prog.Prog // self-contained program for the kept units
	describe func(i int) string           // one-line description of unit i, for logs

	// The fields below are optional; unset, a reduction behaves as it always did.

	// programs is the ordered list of programs a probe of mask runs, each as its
	// own program in one executor session. Unset: the one program extract(mask).
	programs func(mask uint64) []seqItem
	// search replaces searchCulprit. It may probe the full set first and returns
	// 0 when nothing reproduces at all (the stage's "no repro").
	search func(pred func(uint64) bool, st *ddState) uint64
	// searchProbes is how many probes search adds over projectedProbes, for the
	// plan line.
	searchProbes int
	// noVerify skips the isolation re-check: a later stage re-checks the answer.
	noVerify bool
	// ringHash extends the checkpoint's identity (ddState.RingHash) for a
	// reduction over a ring, whose units are slots.
	ringHash string
}

// probeItems is the ordered program list a probe of mask runs.
func (r reduction) probeItems(mask uint64) []seqItem {
	if r.programs != nil {
		return r.programs(mask)
	}
	return []seqItem{{p: r.extract(mask)}}
}

// render is the file written for mask: the program itself for a one-program
// probe, the multi-slot format (multislot.go) for several.
func (r reduction) render(mask uint64) []byte {
	return renderItems(r.probeItems(mask))
}

// plural renders a count with its noun, adding an "s" for anything but one,
// e.g. plural(1, "call") == "1 call", plural(3, "connection") == "3 connections".
func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// readProg reads and deserializes a syzkaller program file.
func readProg(target *prog.Target, progFile string) (*prog.Prog, error) {
	data, err := os.ReadFile(progFile)
	if err != nil {
		return nil, fmt.Errorf("read program: %w", err)
	}
	p, err := target.Deserialize(data, prog.NonStrict)
	if err != nil {
		return nil, fmt.Errorf("deserialize program: %w", err)
	}
	return p, nil
}

// reductionKind names the reduction stages. It is stored in the checkpoint
// (ddState.Kind) so -emit-culprit can rebuild the matching reduction.
const (
	kindConnection = "connection"
	kindCall       = "call"
	// The ring stages (ringhang.go, -hang-ring and -crash-ring): units are ring
	// slots, or method calls across several slots that still run as separate
	// programs.
	kindSlot  = "slot"
	kindXCall = "xcall"
)

// connReduction builds the connection-level reduction for p: units are
// connections (an open plus every call using its handle).
func connReduction(p *prog.Prog) (reduction, error) {
	conns, orphans := identifyConnections(p)
	if len(conns) == 0 {
		return reduction{}, fmt.Errorf("no connections found")
	}
	if len(orphans) > 0 {
		log.Logf(0, "Note: %s belong to no connection and are dropped.", plural(len(orphans), "call"))
	}
	return reduction{
		label:    kindConnection,
		n:        len(conns),
		extract:  func(mask uint64) *prog.Prog { return extractConnections(p, conns, mask) },
		describe: func(i int) string { return describeConnection(p, conns[i]) },
	}, nil
}

// runConnMinimize reduces the program to its minimal crashing set of
// connections. This runs first, to fix which connections matter before
// -minimize-calls pares down their calls.
func runConnMinimize(target *prog.Target, progFile string) error {
	p, err := readProg(target, progFile)
	if err != nil {
		return err
	}
	red, err := connReduction(p)
	if err != nil {
		return fmt.Errorf("%w in %s", err, progFile)
	}
	culpritPath := resolveCulpritPath(progFile)
	if err := minimize(target, p, resolveStatePath(progFile, "conn_state.json"),
		culpritPath, red); err != nil {
		return err
	}
	// minimize returns only when the culprit is written (a crashing probe reboots
	// the box and kills the process mid-search), so it is safe to translate now.
	return maybeEmitJSON(target, culpritPath)
}

// stageResult is how a finished search ended.
type stageResult struct {
	minimal   uint64
	verified  bool
	exhausted bool
	tooLarge  bool
	// noRepro: the reduction's search probed the full set first and it did not
	// reproduce (only reductions with a custom search can say so).
	noRepro bool
	// verifiedAt / verifiedBoot: when and on which boot a -target_hang culprit
	// hung on its own (ddState.VerifiedAt/VerifiedBoot).
	verifiedAt   float64
	verifiedBoot float64
}

// minimize searches the reduction on device for the smallest subset of units
// that still crashes, checkpointing to statePath (crash-safe across reboots) and
// writing the resulting reproducer to culpritPath. It is the shared engine for
// -minimize-conn and -minimize-calls.
func minimize(target *prog.Target, p *prog.Prog, statePath, culpritPath string, red reduction) error {
	res, err := minimizeStage(target, progHash(p), statePath, culpritPath, red)
	if err != nil {
		return err
	}
	if res.noRepro {
		return fmt.Errorf("nothing reproduced, not even the full set")
	}
	return finishMinimize(red, res, culpritPath)
}

// minimizeStage is minimize without writing the culprit: the search, its
// checkpoint, and (unless red.noVerify) the isolation re-check. hash is the
// checkpoint identity of what is being reduced.
func minimizeStage(target *prog.Target, hash, statePath, culpritPath string,
	red reduction) (stageResult, error) {
	log.Logf(0, "Minimizing %s:", plural(red.n, red.label))
	for i := 0; i < red.n; i++ {
		log.Logf(0, "  [%d] %s", i, red.describe(i))
	}
	log.Logf(0, "Checkpoint: %s", statePath)

	// When a target signature + confirm command are supplied, gate the reboot-as-
	// crash recovery on a matching panic report, so a second bug that fires during
	// a probe is not misattributed to that subset (see gate.go).
	gate := newGate()

	state := loadDdStateRing(statePath, red.n, hash, red.label, red.ringHash, gate)
	logDdState(state)
	logPlan(state, red)
	if *flagTargetHang {
		log.Logf(0, "Hang target: a subset that does not return within %ds REPRODUCES; "+
			"each one found costs a reboot.", *flagProgTimeout)
		// A hang from this very boot still wedges the device: every probe would
		// time out, and here a timeout is a positive. Refuse rather than invent.
		if key := state.pendingHangThisBoot(); key != "" {
			failf("subset %s hung on this boot and the box has not rebooted since; the "+
				"coverage device is still held. Reboot, then relaunch.", key)
		}
	}
	if state.CrashRing {
		log.Logf(0, "Crash ring: a subset that does not return within %ds is ANOTHER bug; it costs "+
			"a reboot and is then recorded as not reproducing the crash.", *flagProgTimeout)
	}
	saveOtherCrashes(state, statePath, culpritPath, red)
	// culprit.syz is only written when the search completes. Any file left from an
	// earlier run describes a different (or abandoned) reduction, and a stale one
	// is easy to mistake for this run's output — drop it now rather than let it
	// outlive a run that panics before finishing.
	if err := os.Remove(culpritPath); err != nil && !os.IsNotExist(err) {
		return stageResult{}, fmt.Errorf("remove stale culprit: %w", err)
	}
	save := func() {
		if err := saveDdState(statePath, state); err != nil {
			failf("checkpoint: %v", err)
		}
	}
	// The memoized, checkpointed, crash-safe predicate. On a memo hit it replays
	// instantly (no device run); otherwise it fsyncs the pending mask, runs the
	// subset on device, and records the result. A crashing subset reboots the box
	// and kills this process mid-probe — the campaign relaunches and loadDdState
	// recovers the pending mask as a crash.
	pred := func(mask uint64) bool {
		key := maskKey(mask)
		if r, ok := state.Memo[key]; ok {
			return r
		}
		items := red.probeItems(mask)
		progs := make([]*prog.Prog, len(items))
		calls := 0
		for i, it := range items {
			progs[i] = it.p
			calls += len(it.p.Calls)
			// Too large for the executor: it would run a prefix and die, so a clean
			// return would be a verdict on calls that never ran. Decided without the
			// device, so the same answer comes back on every replay of the memo.
			if len(it.p.Calls) > maxExecCalls {
				if !slices.Contains(state.Untestable, key) {
					state.Untestable = append(state.Untestable, key)
					save()
					log.Logf(0, "Cannot test %s %v: a program has %d calls, over the executor's "+
						"limit of %d. Skipped -- NOT counted as \"no %s\".", plural(popcount(mask), red.label),
						setBits(mask), len(it.p.Calls), maxExecCalls, reproNoun())
				}
				return false
			}
		}
		what := fmt.Sprintf("%d calls", calls)
		if len(items) > 1 {
			what = fmt.Sprintf("%d programs, %d calls, one executor", len(items), calls)
		}
		probesThisBoot++
		probeStart := time.Now()
		// Checkpoint the pending subset before running it: a crashing subset panics
		// the box, and this fsync'd record is the only trace that survives to the
		// next boot, where it is recovered as a crash.
		state.Attempting = key
		state.AttemptingAt = gateNow()
		state.AttemptingUnit = nil
		save()
		log.Logf(0, "Testing %s %v — %s ...", plural(popcount(mask), red.label), setBits(mask), what)
		// A crash-ring probe also records, before each of its programs is sent,
		// which one is running: the panic says nothing about it, and the slots
		// after it never ran (ddState.CrashedAt).
		var onSend func(int)
		if state.CrashRing {
			onSend = func(idx int) {
				if idx >= 0 && idx < len(items) {
					unit := items[idx].unit
					state.AttemptingUnit = &unit
					save()
				}
			}
		}
		res, err := execProbe(target, progs, onSend)
		// An executor error means the probe never reached the kernel: retry the
		// same probe (a session that failed to start is often transient).
		for attempt := 1; err != nil && !errors.Is(err, errProgHang) && attempt < maxProbeAttempts; attempt++ {
			log.Logf(0, "  (executor error, box still up -- the probe did not run; attempt %d of %d: %v)",
				attempt+1, maxProbeAttempts, err)
			res, err = execProbe(target, progs, onSend)
		}
		if err != nil {
			// A hang is not an executor error and must not be counted as one.
			// Hunting a hang, it is the answer (hang.go); otherwise an obstacle,
			// and in a crash-ring search another bug (OtherHangs).
			if errors.Is(err, errProgHang) {
				hung := 0
				if res.Hung >= 0 && res.Hung < len(items) {
					hung = res.Hung
				}
				data := renderItems(items[:hung+1])
				if *flagTargetHang {
					state.setHungAt(key, items[hung].unit)
					hangReproduced(state, statePath, culpritPath, key, data, false)
				}
				if state.CrashRing {
					state.noteOtherHang(key, items[hung].unit, false)
				}
				failHang(state, statePath, culpritPath, key, data)
			}
			// The probe never ran. Returning false here would be read by the search
			// as "does not reproduce" -- not memoized, but acted on: a step that
			// probes the full set first would end the stage as no-repro without a
			// single program having run (what a version-mismatched executor did to
			// three crash-ring jobs on 10/12). So there is no verdict to give: leave
			// the memo untouched and end the launch; the driver relaunches it.
			state.Attempting, state.AttemptingAt, state.AttemptingUnit = "", 0, nil
			save()
			failf("the executor could not run probe %v after %d attempts (last: %v).\n"+
				"Nothing was tested, so no verdict is recorded. The usual causes: a working "+
				"directory the invoking user cannot write (the executor creates its shmem file "+
				"and per-program tmpdir relative to its cwd and dies with \"SYZFAIL: shmem open "+
				"failed ... errno 13\"), or a syz-ring-repro and syz-executor from different "+
				"builds (\"mismatching manager/executor git revisions\").",
				setBits(mask), maxProbeAttempts, err)
		}
		// Reaching here means the subset ran and did not panic the kernel.
		state.Memo[key] = false
		state.Attempting, state.AttemptingAt, state.AttemptingUnit = "", 0, nil
		state.CleanMs += time.Since(probeStart).Milliseconds()
		state.CleanProbes++
		save()
		log.Logf(0, "  no %s (%s)", reproNoun(), time.Since(probeStart).Round(time.Millisecond))
		return false
	}

	var minimal uint64
	if red.search != nil {
		minimal = red.search(pred, state)
	} else {
		minimal = searchCulprit(red.n, *flagMaxK, pred)
	}
	if minimal == 0 {
		// Only a custom search returns 0: it probed the full set and that did not
		// reproduce. There is nothing to minimize and nothing to verify.
		state.Exhausted = true
		save()
		log.Logf(0, "Nothing %s: not even the full set of %s.", reproNoun()+"s", plural(red.n, red.label))
		return stageResult{noRepro: true, exhausted: true}, nil
	}
	verified := false
	if !red.noVerify {
		verified = verifyCulprit(target, state, statePath, culpritPath, red, minimal, probesThisBoot)
		// The search has returned, so every subset it wanted has been probed. If
		// the answer still is not verified, verification has been attempted and
		// failed -- there is no further work that would change the result, and the
		// caller must be told to stop relaunching us.
		if !verified && (state.exhaustedFor(minimal) || state.CulpritTooLarge) {
			state.Exhausted = true
		}
	}
	// Persist the terminal state so the on-disk checkpoint reflects the finished
	// run. Two paths otherwise leave it stale: a verification that crashed and was
	// recovered on the next boot sets VerifiedCrash only in memory (loadDdState),
	// and the trivial n<=1 search saves nothing at all — so without this the file
	// would keep showing a pending "verifying" mask after the run has completed.
	save()
	return stageResult{minimal: minimal, verified: verified, exhausted: state.Exhausted,
		tooLarge: state.CulpritTooLarge, verifiedAt: state.VerifiedAt,
		verifiedBoot: state.VerifiedBoot}, nil
}

// logPlan states the search's worst case up front, in probes and in time: clean
// probes at their measured mean, and positives (each a hang and a reboot under
// -target_hang) at their measured cost when known.
func logPlan(state *ddState, red reduction) {
	probes := projectedProbes(red.n, *flagMaxK) + red.searchProbes
	log.Logf(0, "Plan: try the smallest subsets first (up to %d at a time, ~%d test runs), "+
		"then bisect if that isn't enough.", *flagMaxK, probes)
	if !*flagTargetHang {
		return
	}
	positives := 2 // enumeration's only positive is the answer, plus its re-check
	if red.noVerify {
		positives = 1
	}
	clean := time.Duration(state.meanProbeMs()) * time.Millisecond
	cleanNote := "measured"
	if state.CleanProbes == 0 {
		clean, cleanNote = 2*time.Second, "guessed; nothing measured yet"
	}
	hang := time.Duration(state.meanHangMs()) * time.Millisecond
	hangNote := "measured: timeout + reboot + relaunch"
	if state.HangProbes == 0 {
		hang, hangNote = progTimeout()+3*time.Minute, "guessed: timeout + ~3min reboot"
	}
	total := time.Duration(probes)*clean + time.Duration(positives)*hang
	log.Logf(0, "Projected cost: %d probes x %v (%s) + %d positive(s) x %v (%s) = up to %v.",
		probes, clean.Round(time.Millisecond), cleanNote, positives, hang.Round(time.Second),
		hangNote, total.Round(time.Second))
}

// maxExecCalls is the executor's per-program call limit (kMaxCalls in
// executor/executor.cc). A longer program fails with "too many calls in output"
// part-way through, so it cannot be tested at all -- which is a different
// outcome from "ran and did not crash", and must never be recorded as one.
// Fuzzing never reaches it (prog.MaxCalls is 40); a merged ring buffer does.
const maxExecCalls = 64

// failHang records that the program for mask key never returned, saves it as
// hang.syz, and exits. The program wedged a kernel thread, which on this target
// leaves the executor in uninterruptible sleep holding the coverage device: no
// further program can run on this boot, so continuing would fabricate verdicts.
// The mask stays out of the memo; the caller counts hangs across reboots and
// decides when a subset that keeps hanging is the answer.
func failHang(state *ddState, statePath, culpritPath, key string, data []byte) {
	state.Attempting, state.AttemptingAt, state.AttemptingUnit = "", 0, nil
	state.Verifying, state.VerifyingAt = "", 0
	state.Hanging, state.HangingAt = key, gateNow()
	saveHang(culpritPath, data)
	if err := saveDdState(statePath, state); err != nil {
		failf("checkpoint: %v", err)
	}
	mask, _ := strconv.ParseUint(key, 16, 64)
	failf("subset %v HUNG: no result after %ds (a healthy program here takes ~2ms).\n"+
		"The wedged executor is in uninterruptible sleep and holds the coverage device, "+
		"so nothing further can run on this boot -- SIGKILL cannot reach it.\n"+
		"Capture the stack before rebooting, it names the blocked call:\n"+
		"  sudo fuzz-session.py diagnose-hang\n"+
		"Then REBOOT; the checkpoint records this subset and the search resumes from it.",
		setBits(mask), *flagProgTimeout)
}

// saveOtherCrashes writes the program of every subset that crashed the box with
// a different bug, as other_<sig>.syz next to the culprit. The first subset seen
// for a signature is kept; later ones for the same signature are not written
// over it. Best-effort: the crash is already recorded in the checkpoint.
func saveOtherCrashes(state *ddState, statePath, culpritPath string, red reduction) {
	changed := false
	for i := range state.OtherCrashes {
		o := &state.OtherCrashes[i]
		if o.Saved != "" {
			continue
		}
		mask, err := strconv.ParseUint(o.Mask, 16, 64)
		if err != nil || mask&^fullMask(red.n) != 0 {
			continue
		}
		path := otherPath(culpritPath, o.Sig)
		if _, err := os.Stat(path); err != nil {
			if err := atomicWriteFile(path, red.render(mask)); err != nil {
				log.Logf(0, "could not save the other bug's program to %s: %v", path, err)
				continue
			}
			log.Logf(0, "Subset %v crashed with a DIFFERENT bug (%s); its program is saved as %s",
				setBits(mask), o.Sig, path)
		}
		o.Saved = path
		changed = true
	}
	if changed {
		if err := saveDdState(statePath, state); err != nil {
			failf("checkpoint: %v", err)
		}
	}
}

// saveHang writes the program(s) that hung next to the culprit, as hang.syz, so
// the caller can bench them once the same subset keeps hanging. Best-effort: the
// hang itself is already recorded in the checkpoint.
func saveHang(culpritPath string, data []byte) {
	path := filepath.Join(filepath.Dir(culpritPath), "hang.syz")
	if err := atomicWriteFile(path, data); err != nil {
		log.Logf(0, "could not save the hung program to %s: %v", path, err)
	}
}

// verifyCulprit re-runs the culprit on its own to confirm it reproduces without
// help from earlier probes. Probes share a kernel boot — only the crashing ones
// reboot the box — so a subset can panic on zone or driver state some previous
// subset left behind, and be blamed for a crash it did not cause.
//
// The check is the same crash-as-signal trick as the search: checkpoint the mask
// under Verifying, run it, and let the panic-reboot be the positive result. A
// re-check that returns is a *negative* result, recorded in VerifyFailed so it
// is attempted once and cannot loop.
func verifyCulprit(target *prog.Target, state *ddState, statePath, culpritPath string,
	red reduction, minimal uint64, probesThisBoot int) bool {
	key := maskKey(minimal)
	units := setBits(minimal)
	if state.VerifiedCrash == key {
		return true
	}
	if slices.Contains(state.VerifyFailed, key) {
		log.Logf(0, "Culprit %v did NOT %s on its own — the %s during the search probably "+
			"needed leftover state from an earlier test on the same boot.", units, reproNoun(), reproNoun())
		return false
	}
	state.CulpritTooLarge = false
	items := red.probeItems(minimal)
	progs := make([]*prog.Prog, len(items))
	for i, it := range items {
		progs[i] = it.p
		if len(it.p.Calls) > maxExecCalls {
			state.CulpritTooLarge = true
			log.Logf(0, "Culprit %v has a program of %d calls, over the executor's limit of %d: "+
				"it cannot be run, so it cannot be re-checked. That is not a failed verification.",
				units, len(it.p.Calls), maxExecCalls)
			return false
		}
	}
	if probesThisBoot > 0 {
		log.Logf(0, "Re-checking culprit %v on its own (heads up: %d test(s) already ran this "+
			"boot, so the kernel isn't pristine) ...", units, probesThisBoot)
	} else {
		log.Logf(0, "Re-checking culprit %v on its own, as the first program this boot ...", units)
	}
	state.Verifying = key
	state.VerifyingAt = gateNow()
	if err := saveDdState(statePath, state); err != nil {
		failf("checkpoint: %v", err)
	}
	if res, err := execSequence(target, progs); err != nil {
		// A hang is not a failed re-check: the culprit did not return, and the
		// wedged executor holds the device, so nothing else can run this boot.
		if errors.Is(err, errProgHang) {
			hung := min(max(res.Hung, 0), len(items)-1)
			data := renderItems(items[:hung+1])
			if *flagTargetHang {
				hangReproduced(state, statePath, culpritPath, key, data, true)
			}
			if state.CrashRing {
				// Another bug: the re-check fails after the reboot (recoverRingHang).
				state.noteOtherHang(key, items[hung].unit, true)
			}
			failHang(state, statePath, culpritPath, key, data)
		}
		log.Logf(0, "  (executor error during re-check: %v)", err)
	}
	// Still here, so the culprit did not reproduce in isolation.
	state.Verifying = ""
	state.VerifyingAt = 0
	state.VerifyFailed = append(state.VerifyFailed, key)
	if err := saveDdState(statePath, state); err != nil {
		failf("checkpoint: %v", err)
	}
	log.Logf(0, "Culprit %v did NOT %s on its own.", units, reproNoun())
	return false
}

func finishMinimize(red reduction, res stageResult, culpritPath string) error {
	minimal := res.minimal
	items := red.probeItems(minimal)
	if err := os.WriteFile(culpritPath, renderItems(items), 0644); err != nil {
		return fmt.Errorf("write culprit: %w", err)
	}
	if err := syncDir(filepath.Dir(culpritPath)); err != nil {
		return fmt.Errorf("sync culprit dir: %w", err)
	}
	status := "NOT verified (never re-checked on its own)"
	if res.verified {
		status = "verified (crashes on its own)"
		if *flagTargetHang {
			status = "verified (hangs on its own)"
		}
	} else if res.tooLarge {
		status = fmt.Sprintf("NOT verified — over the executor's %d-call limit, so it could not be run",
			maxExecCalls)
	} else if res.exhausted {
		status = fmt.Sprintf("NOT verified — re-checked and it did NOT %s alone (search exhausted)",
			reproNoun())
	}
	calls := 0
	for _, it := range items {
		calls += len(it.p.Calls)
	}
	log.Logf(0, "")
	log.Logf(0, "Minimal culprit: %s, %s.", plural(popcount(minimal), red.label), status)
	for _, i := range setBits(minimal) {
		log.Logf(0, "  [%d] %s", i, red.describe(i))
	}
	log.Logf(0, "Wrote %d-call reproducer to %s", calls, culpritPath)
	if res.tooLarge {
		log.Logf(0, "")
		log.Logf(0, "No smaller subset that fits the executor reproduced. Replay the ring "+
			"buffer as it was fuzzed (-replay-ring) to tell whether the crash reproduces at all.")
	} else if res.exhausted && !res.verified {
		log.Logf(0, "")
		log.Logf(0, "This is the final answer for this program: no subset reproduces on "+
			"its own, so the bug needs state an earlier program leaves behind. Treat the "+
			"sequence above as a lead, not a proof — re-running will not improve it.")
	}
	return nil
}

// probesThisBoot counts probes actually run by this process (this boot), as
// opposed to replayed from a memo, across every stage it runs. Verification is
// only fully meaningful when it is zero: a subset re-checked after other probes
// have run is exposed to the very accumulated kernel state the re-check exists
// to rule out.
var probesThisBoot int

// How many back-to-back executor failures mean the environment is broken rather
// than a program being flaky. Small: a healthy run has essentially none.
const maxExecErrStreak = 10

// How many times a probe whose executor session failed to run is tried before
// the launch ends without a verdict (minimizeStage): an unrun probe is never a
// "no crash".
const maxProbeAttempts = 3
