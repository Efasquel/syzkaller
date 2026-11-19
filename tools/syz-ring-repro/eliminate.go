// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// On-device execution loop for connection-elimination. The pure logic lives in
// connection.go (grouping), search.go (strategy) and ddmin.go (halving,
// checkpoint); this file drives them against the real executor via RunLocal.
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
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/syzkaller/pkg/csource"
	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/rpcserver"
	"github.com/google/syzkaller/pkg/tool"
	"github.com/google/syzkaller/pkg/vminfo"
	"github.com/google/syzkaller/prog"
)

// reduction describes a family of subprograms of p indexed by a bitmask over n
// units — bit i keeps unit i. Connection-minimization and call-minimization are
// two instances; everything below (the crash-safe search, the checkpoint, and
// the isolation re-check) is identical for both and lives in minimize.
type reduction struct {
	label    string                       // singular noun for logs: "connection", "call"
	n        int                          // number of reducible units (mask width)
	extract  func(mask uint64) *prog.Prog // self-contained program for the kept units
	describe func(i int) string           // one-line description of unit i, for logs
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

// reductionKind names the two reduction stages. It is stored in the checkpoint
// (ddState.Kind) so -emit-culprit can rebuild the matching reduction.
const (
	kindConnection = "connection"
	kindCall       = "call"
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

// minimize searches the reduction on device for the smallest subset of units
// that still crashes, checkpointing to statePath (crash-safe across reboots) and
// writing the resulting reproducer to culpritPath. It is the shared engine for
// -minimize-conn and -minimize-calls.
func minimize(target *prog.Target, p *prog.Prog, statePath, culpritPath string, red reduction) error {
	log.Logf(0, "Minimizing %s in this program:", plural(red.n, red.label))
	for i := 0; i < red.n; i++ {
		log.Logf(0, "  [%d] %s", i, red.describe(i))
	}
	log.Logf(0, "Plan: try the smallest subsets first (up to %d at a time, ~%d test runs), "+
		"then bisect if that isn't enough.", *flagMaxK, projectedProbes(red.n, *flagMaxK))
	log.Logf(0, "Checkpoint: %s", statePath)

	// When a target signature + confirm command are supplied, gate the reboot-as-
	// crash recovery on a matching panic report, so a second bug that fires during
	// a probe is not misattributed to that subset (see gate.go).
	gate := newGate()

	state := loadDdState(statePath, red.n, progHash(p), red.label, gate)
	logDdState(state)
	if *flagTargetHang {
		log.Logf(0, "Hang target: a subset that does not return within %ds REPRODUCES; "+
			"each one found costs a reboot.", *flagProgTimeout)
		// A hang from this very boot still wedges the device: every probe would
		// time out, and here a timeout is a positive. Refuse rather than invent.
		if key := state.pendingHangThisBoot(); key != "" {
			tool.Failf("subset %s hung on this boot and the box has not rebooted since; the "+
				"coverage device is still held. Reboot, then relaunch.", key)
		}
	}
	saveOtherCrashes(state, statePath, culpritPath, red)
	// culprit.syz is only written when the search completes. Any file left from an
	// earlier run describes a different (or abandoned) reduction, and a stale one
	// is easy to mistake for this run's output — drop it now rather than let it
	// outlive a run that panics before finishing.
	if err := os.Remove(culpritPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale culprit: %w", err)
	}
	// Probes actually run on this boot, as opposed to replayed from the memo.
	// Verification is only fully meaningful when this is zero: a subset re-checked
	// after other probes have run is exposed to the very accumulated kernel state
	// the re-check exists to rule out.
	probesThisBoot := 0
	// Consecutive probes that never reached the kernel because the executor died.
	// These carry NO information about the subset, and recording them as negatives
	// silently produces a confident wrong answer -- one real run fabricated 12,692
	// "no crash" verdicts from an unwritable working directory without executing a
	// single program.
	execErrStreak := 0
	// The memoized, checkpointed, crash-safe predicate. On a cache hit it replays
	// instantly (no device run); otherwise it fsyncs the pending mask, runs the
	// subset on device, and records the result. A crashing subset reboots the box
	// and kills this process inside runProgramOnce — the campaign relaunches and
	// loadDdState recovers the pending mask as a crash.
	pred := func(mask uint64) bool {
		key := maskKey(mask)
		if r, ok := state.Memo[key]; ok {
			return r
		}
		sub := red.extract(mask)
		// Too large for the executor: it would run a prefix and die, so a clean
		// return would be a verdict on calls that never ran. Decided without the
		// device, so the same answer comes back on every replay of the memo.
		if len(sub.Calls) > maxExecCalls {
			if !slices.Contains(state.Untestable, key) {
				state.Untestable = append(state.Untestable, key)
				if err := saveDdState(statePath, state); err != nil {
					tool.Failf("checkpoint: %v", err)
				}
				log.Logf(0, "Cannot test %s %v: %d calls, over the executor's limit of %d. "+
					"Skipped -- NOT counted as \"no crash\".", plural(popcount(mask), red.label),
					setBits(mask), len(sub.Calls), maxExecCalls)
			}
			return false
		}
		probesThisBoot++
		probeStart := time.Now()
		// Checkpoint the pending subset before running it: a crashing subset panics
		// the box, and this fsync'd record is the only trace that survives to the
		// next boot, where it is recovered as a crash.
		state.Attempting = key
		state.AttemptingAt = gateNow()
		if err := saveDdState(statePath, state); err != nil {
			tool.Failf("checkpoint: %v", err)
		}
		log.Logf(0, "Testing %s %v — %d calls ...", plural(popcount(mask), red.label), setBits(mask), len(sub.Calls))
		if err := runProgramOnce(target, sub); err != nil {
			// A hang is not an executor error and must not be counted as one.
			// Hunting a hang, it is the answer (hang.go); otherwise an obstacle.
			if errors.Is(err, errProgHang) {
				if *flagTargetHang {
					hangReproduced(state, statePath, culpritPath, key, sub, false)
				}
				failHang(state, statePath, culpritPath, key, sub)
			}
			execErrStreak++
			log.Logf(0, "  (executor error, box still up — NOT recorded, %d in a row: %v)",
				execErrStreak, err)
			if execErrStreak >= maxExecErrStreak {
				tool.Failf("the executor failed %d probes in a row (last: %v).\n"+
					"Nothing has been tested, so minimization cannot make progress. The usual "+
					"cause is a working directory the invoking user cannot write: the executor "+
					"creates its shmem file and per-program tmpdir relative to its cwd, and dies "+
					"with \"SYZFAIL: shmem open failed ... errno 13\". Run from a directory that "+
					"user owns.", execErrStreak, err)
			}
			// Leave the memo untouched: a subset we never managed to run must be
			// re-probed on a later boot, not replayed as a verdict we never measured.
			state.Attempting = ""
			state.AttemptingAt = 0
			if err := saveDdState(statePath, state); err != nil {
				tool.Failf("checkpoint: %v", err)
			}
			return false
		}
		execErrStreak = 0
		// Reaching here means the subset ran and did not panic the kernel.
		state.Memo[key] = false
		state.Attempting = ""
		state.AttemptingAt = 0
		state.CleanMs += time.Since(probeStart).Milliseconds()
		state.CleanProbes++
		if err := saveDdState(statePath, state); err != nil {
			tool.Failf("checkpoint: %v", err)
		}
		log.Logf(0, "  no %s (%s)", reproNoun(), time.Since(probeStart).Round(time.Millisecond))
		return false
	}

	minimal := searchCulprit(red.n, *flagMaxK, pred)
	verified := verifyCulprit(target, state, statePath, culpritPath, red, minimal, probesThisBoot)
	// The search has returned, so every subset it wanted has been probed. If the
	// answer still is not verified, verification has been attempted and failed --
	// there is no further work that would change the result, and the caller must
	// be told to stop relaunching us.
	if !verified && (state.exhaustedFor(minimal) || state.CulpritTooLarge) {
		state.Exhausted = true
	}
	// Persist the terminal state so the on-disk checkpoint reflects the finished
	// run. Two paths otherwise leave it stale: a verification that crashed and was
	// recovered on the next boot sets VerifiedCrash only in memory (loadDdState),
	// and the trivial n<=1 search saves nothing at all — so without this the file
	// would keep showing a pending "verifying" mask after the run has completed.
	if err := saveDdState(statePath, state); err != nil {
		tool.Failf("checkpoint: %v", err)
	}
	return finishMinimize(p, red, minimal, culpritPath, verified, state.Exhausted, state.CulpritTooLarge)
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
func failHang(state *ddState, statePath, culpritPath, key string, sub *prog.Prog) {
	state.Attempting, state.AttemptingAt = "", 0
	state.Verifying, state.VerifyingAt = "", 0
	state.Hanging, state.HangingAt = key, gateNow()
	saveHang(culpritPath, sub)
	if err := saveDdState(statePath, state); err != nil {
		tool.Failf("checkpoint: %v", err)
	}
	mask, _ := strconv.ParseUint(key, 16, 64)
	tool.Failf("subset %v HUNG: no result after %ds (a healthy program here takes ~2ms).\n"+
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
			if err := atomicWriteFile(path, red.extract(mask).Serialize()); err != nil {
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
			tool.Failf("checkpoint: %v", err)
		}
	}
}

// saveHang writes the program that hung next to the culprit, as hang.syz, so the
// caller can bench it once the same subset keeps hanging. Best-effort: the hang
// itself is already recorded in the checkpoint.
func saveHang(culpritPath string, p *prog.Prog) {
	path := filepath.Join(filepath.Dir(culpritPath), "hang.syz")
	if err := atomicWriteFile(path, p.Serialize()); err != nil {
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
	sub := red.extract(minimal)
	if len(sub.Calls) > maxExecCalls {
		state.CulpritTooLarge = true
		log.Logf(0, "Culprit %v has %d calls, over the executor's limit of %d: it cannot be "+
			"run, so it cannot be re-checked. That is not a failed verification.",
			units, len(sub.Calls), maxExecCalls)
		return false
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
		tool.Failf("checkpoint: %v", err)
	}
	if err := runProgramOnce(target, sub); err != nil {
		// A hang is not a failed re-check: the culprit did not return, and the
		// wedged executor holds the device, so nothing else can run this boot.
		if errors.Is(err, errProgHang) {
			if *flagTargetHang {
				hangReproduced(state, statePath, culpritPath, key, sub, true)
			}
			failHang(state, statePath, culpritPath, key, sub)
		}
		log.Logf(0, "  (executor error during re-check: %v)", err)
	}
	// Still here, so the culprit did not reproduce in isolation.
	state.Verifying = ""
	state.VerifyingAt = 0
	state.VerifyFailed = append(state.VerifyFailed, key)
	if err := saveDdState(statePath, state); err != nil {
		tool.Failf("checkpoint: %v", err)
	}
	log.Logf(0, "Culprit %v did NOT %s on its own.", units, reproNoun())
	return false
}

func finishMinimize(p *prog.Prog, red reduction, minimal uint64, culpritPath string,
	verified, exhausted, tooLarge bool) error {
	sub := red.extract(minimal)
	if err := os.WriteFile(culpritPath, sub.Serialize(), 0644); err != nil {
		return fmt.Errorf("write culprit: %w", err)
	}
	if err := syncDir(filepath.Dir(culpritPath)); err != nil {
		return fmt.Errorf("sync culprit dir: %w", err)
	}
	status := "NOT verified (never re-checked on its own)"
	if verified {
		status = "verified (crashes on its own)"
		if *flagTargetHang {
			status = "verified (hangs on its own)"
		}
	} else if tooLarge {
		status = fmt.Sprintf("NOT verified — over the executor's %d-call limit, so it could not be run",
			maxExecCalls)
	} else if exhausted {
		status = fmt.Sprintf("NOT verified — re-checked and it did NOT %s alone (search exhausted)",
			reproNoun())
	}
	log.Logf(0, "")
	log.Logf(0, "Minimal culprit: %s, %s.", plural(popcount(minimal), red.label), status)
	for _, i := range setBits(minimal) {
		log.Logf(0, "  [%d] %s", i, red.describe(i))
	}
	log.Logf(0, "Wrote %d-call reproducer to %s", len(sub.Calls), culpritPath)
	if tooLarge {
		log.Logf(0, "")
		log.Logf(0, "No smaller subset that fits the executor reproduced. Replay the ring "+
			"buffer as it was fuzzed (-replay-ring) to tell whether the crash reproduces at all.")
	} else if exhausted {
		log.Logf(0, "")
		log.Logf(0, "This is the final answer for this program: no subset reproduces on "+
			"its own, so the bug needs state an earlier program leaves behind. Treat the "+
			"sequence above as a lead, not a proof — re-running will not improve it.")
	}
	return nil
}

// runProgramOnce runs a single program once via RunLocal and returns when the box
// is still up (nil on clean completion). A kernel panic reboots the machine and
// kills this process, so a crash never returns here — it is observed out-of-band
// via the checkpoint on the next boot.
// How many back-to-back executor failures mean the environment is broken rather
// than a program being flaky. Small: a healthy run has essentially none.
const maxExecErrStreak = 10

// errProgHang is returned when a program did not finish within flagProgTimeout.
// It is a RESULT, not a failure: the program wedged a kernel thread and never
// returned, which is exactly what a driver hang looks like from here.
var errProgHang = errors.New("program did not return (hang)")

func runProgramOnce(target *prog.Target, p *prog.Prog) error {
	sandbox, err := flatrpc.SandboxToFlags(*flagSandbox)
	if err != nil {
		return err
	}
	env := sandbox
	if *flagDebug {
		env |= flatrpc.ExecEnvDebug
	}
	// A DEADLINE, not just a cancel. The context used to be cancelled only by the
	// request's done callback, so a program that never completed left RunLocal
	// blocked forever -- the minimizer would wedge indefinitely on any probe that
	// hung, including during an ordinary crash minimization. A healthy program on
	// this target runs in about 2ms, so the default is many hundreds of times the
	// mean and only ever pays out on a genuine hang.
	rpcCtx, done := context.WithTimeout(context.Background(),
		time.Duration(*flagProgTimeout)*time.Second)
	src := &singleProg{
		prog: p,
		done: done,
		opts: flatrpc.ExecOpts{
			EnvFlags:   env,
			ExecFlags:  flatrpc.ExecFlagThreaded | flatrpc.ExecFlagDedupCover,
			SandboxArg: int64(*flagSandboxArg),
		},
	}
	cfg := &rpcserver.LocalConfig{
		Config: rpcserver.Config{
			Config: vminfo.Config{
				Target:     target,
				VMType:     "none",
				Features:   flatrpc.AllFeatures,
				Debug:      *flagDebug,
				Sandbox:    sandbox,
				SandboxArg: int64(*flagSandboxArg),
				KcovDevice: *flagKcovDevice,
			},
			Procs:      1,
			Slowdown:   *flagSlowdown,
			KcovDevice: *flagKcovDevice,
			KextID:     *flagKextID,
		},
		Executor:         resolveExecutor(),
		HandleInterrupts: true,
		MachineChecked:   src.machineChecked,
		OutputWriter:     os.Stderr,
	}
	err = rpcserver.RunLocal(rpcCtx, cfg)
	// Distinguish "the deadline fired" from "the program finished and cancelled
	// us". Both cancel the context, so the error alone cannot tell them apart.
	if rpcCtx.Err() == context.DeadlineExceeded && !src.finished.Load() {
		return errProgHang
	}
	return err
}

// singleProg is a queue.Source that yields exactly one program and then signals
// RunLocal to stop by cancelling its context in the request's done callback.
type singleProg struct {
	prog *prog.Prog
	opts flatrpc.ExecOpts
	done func()
	// Set the moment the program's result comes back, so a deadline that fires
	// during teardown is not misread as a hang.
	finished atomic.Bool
	mu       sync.Mutex
	sent     bool
}

func (s *singleProg) machineChecked(features flatrpc.Feature, _ map[*prog.Syscall]bool) queue.Source {
	s.opts.EnvFlags |= csource.FeaturesToFlags(features, nil)
	return queue.DefaultOpts(s, s.opts)
}

func (s *singleProg) Next() *queue.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sent {
		return nil
	}
	s.sent = true
	req := &queue.Request{Prog: s.prog}
	req.OnDone(func(_ *queue.Request, _ *queue.Result) bool {
		s.finished.Store(true)
		s.done()
		return true
	})
	return req
}
