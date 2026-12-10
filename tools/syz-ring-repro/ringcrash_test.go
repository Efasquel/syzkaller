// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/prog"
)

// crashSignal is a kernel panic in the fake box: it ends the process mid-probe
// with no chance to save anything, as the real one does.
type crashSignal struct{}

// crashWorld is ringWorld running a -crash-ring job: its fake kernel panics
// (crashes) and may also wedge a program (hangsIn), which here is another bug.
type crashWorld struct {
	*ringWorld
	crashes func(i int, seenA bool, p *prog.Prog) bool
	hangsIn func(i int, seenA bool, p *prog.Prog) bool
}

func newCrashWorld(t *testing.T, methods int) *crashWorld {
	return asCrash(newRingWorld(t, methods), "ring_crash.json")
}

// asCrash turns w into a -crash-ring job whose top-level state is state, in
// w's job dir.
func asCrash(w *ringWorld, state string) *crashWorld {
	old := *flagCrashRing
	w.t.Cleanup(func() { *flagCrashRing = old })
	*flagTargetHang = false // ringWorld restores it
	*flagState = filepath.Join(w.job, state)
	*flagCulprit = filepath.Join(w.job, "culprit.syz")
	cw := &crashWorld{ringWorld: w}
	cw.crashes = func(int, bool, *prog.Prog) bool { return false }
	cw.hangsIn = func(int, bool, *prog.Prog) bool { return false }
	execSequence = cw.exec
	return cw
}

func slotMarks(s string) string {
	var marks []string
	for _, sel := range []string{selA, selB, selH, selD} {
		if strings.Contains(s, sel) {
			marks = append(marks, sel[len(sel)-1:])
		}
	}
	return strings.Join(marks, "")
}

func (w *crashWorld) exec(_ *prog.Target, progs []*prog.Prog) (seqResult, error) {
	seenA := false
	var desc []string
	for i, p := range progs {
		notifySend(i) // what seqSource.Next does before handing the program out
		s := string(p.Serialize())
		desc = append(desc, slotMarks(s)+fmt.Sprintf(":%d", len(p.Calls)))
		if w.crashes(i, seenA, p) {
			w.probes = append(w.probes, strings.Join(desc, " ")+" CRASH")
			panic(crashSignal{})
		}
		if w.hangsIn(i, seenA, p) {
			w.probes = append(w.probes, strings.Join(desc, " ")+" HANG")
			return seqResult{Ran: i, Hung: i}, errProgHang
		}
		seenA = seenA || strings.Contains(s, selA)
	}
	w.probes = append(w.probes, strings.Join(desc, " "))
	return seqResult{Ran: len(progs), Hung: -1}, nil
}

// launch runs the job once: "crash" when the box panicked mid-probe, "exit"
// when the process exited (a hang, or a refusal), "" when the job finished.
func (w *crashWorld) launch() (outcome, msg string) {
	defer func() {
		if r := recover(); r != nil {
			switch e := r.(type) {
			case crashSignal:
				outcome = "crash"
			case exitSignal:
				outcome, msg = "exit", e.msg
			default:
				panic(r)
			}
		}
	}()
	if err := runCrashRing(w.tgt, w.ring); err != nil {
		w.t.Fatalf("runCrashRing: %v", err)
	}
	return "", ""
}

// run relaunches the job, rebooting after every panic and hang, until it ends.
func (w *crashWorld) run() *ringHangState {
	for i := 0; i < 20; i++ {
		outcome, msg := w.launch()
		if outcome == "" {
			return w.state()
		}
		if outcome == "exit" && !strings.Contains(msg, "HUNG") {
			w.t.Fatalf("launch %d exited without a hang: %s", i, msg)
		}
		w.reboot()
	}
	w.t.Fatalf("did not finish in 20 launches; probes:\n%s", strings.Join(w.probes, "\n"))
	return nil
}

func (w *crashWorld) checkpoint(name string) *ddState {
	s := readDdState(filepath.Join(w.job, name))
	if s == nil {
		w.t.Fatalf("no checkpoint %s", name)
	}
	return s
}

func has(p *prog.Prog, sel string) bool { return strings.Contains(string(p.Serialize()), sel) }

// The panic needs slot A to have run first in the same session, or in the same
// program (so merging keeps it).
func crashesAfterA(_ int, seenA bool, p *prog.Prog) bool {
	return has(p, selH) && (seenA || has(p, selA))
}

func wantProbes(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("probes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The crash pipeline end to end: step 0 replays the whole ring, A B H D (the
// marker names H, but after a panic it can be stale, so D is kept) and panics
// in H, so D never runs; step 1 finds A+H; step 2 merges them and reduces the
// method calls; step 3 verifies. Four reboots, each a panic; the slot each
// panic hit is read back from the checkpoint.
func TestRingCrashMergedPath(t *testing.T) {
	w := newCrashWorld(t, 1)
	w.crashes = crashesAfterA
	st := w.run()
	if st.Kind != ringCrashKind || st.Result != ringVerified || st.Via != "merged" || st.Format != formatSyz {
		t.Fatalf("kind %q result %q via %q format %q, want ring-crash verified via merged as syz",
			st.Kind, st.Result, st.Via, st.Format)
	}
	if !equalInts(st.SlotCulprit, []int{0, 2}) {
		t.Errorf("slot culprit %v, want [0 2] (A and H)", st.SlotCulprit)
	}
	wantProbes(t, w.probes, []string{
		"1:3 2:3 3:3 CRASH", // step 0: the whole ring, panics in H; D never runs
		"3:3",               // step 1, k=0: H alone
		"1:3 3:3 CRASH",     // k=1: A + H
		"13:6 CRASH",        // step 2: A+H merged
		"1:5",               // A's method only
		"3:5",               // H's method only
		"13:6 CRASH",        // step 3: verification
	})
	if w.reboots != 4 {
		t.Errorf("%d reboots, want 4", w.reboots)
	}
	if st.BenchCall != "syz_IOConnectCallMethod" || strings.Join(st.AfterBench, ",") != "syz_IOServiceClose" {
		t.Errorf("bench %q after %v", st.BenchCall, st.AfterBench)
	}
	if st.VerifiedAt == 0 {
		t.Error("verification time not recorded")
	}
	s := w.checkpoint("crash_slot_state.json")
	if !s.CrashRing || s.TargetHang {
		t.Errorf("slot checkpoint crash_ring=%v target_hang=%v", s.CrashRing, s.TargetHang)
	}
	if s.CrashedAt["f"] != 2 || s.CrashedAt["5"] != 2 || s.AttemptingUnit != nil {
		t.Errorf("crashed_at %v attempting_unit %v, want H (2) for both positives", s.CrashedAt,
			s.AttemptingUnit)
	}
	for _, name := range append(ringStageFiles, "ring_hang.json", "merged.syz") {
		if _, err := os.Stat(filepath.Join(w.job, name)); err == nil {
			t.Errorf("a crash job wrote the hang job's %s", name)
		}
	}
	if _, err := os.Stat(filepath.Join(w.job, "crash_merged.syz")); err != nil {
		t.Errorf("merged program not written: %v", err)
	}
	// A finished job answers from its state without probing.
	n := len(w.probes)
	if outcome, _ := w.launch(); outcome != "" || len(w.probes) != n {
		t.Error("a finished job probed again")
	}
}

// Step 0 clean: the ring as fuzzed does not panic; no-repro, no reboot.
func TestRingCrashStepZeroNoRepro(t *testing.T) {
	w := newCrashWorld(t, 1)
	st := w.run()
	if st.Kind != ringCrashKind || st.Result != ringNoRepro {
		t.Fatalf("kind %q result %q, want ring-crash no-repro", st.Kind, st.Result)
	}
	if len(w.probes) != 1 || w.reboots != 0 {
		t.Errorf("%d probes, %d reboots; want only step 0, no reboot", len(w.probes), w.reboots)
	}
}

// When the box goes down in an EARLIER slot than the one executing during
// fuzzing, the slot it went down in -- saved before each program was sent,
// since the panic leaves nothing else -- is the anchor, and the slots after it
// (which never ran) are not part of the culprit.
func TestRingCrashReanchorsOnTheSlotThePanicHit(t *testing.T) {
	w := newCrashWorld(t, 1)
	// B panics once A ran (before it, or merged with it); H is innocent.
	w.crashes = func(_ int, seenA bool, p *prog.Prog) bool { return has(p, selB) && (seenA || has(p, selA)) }
	if outcome, _ := w.launch(); outcome != "crash" {
		t.Fatalf("step 0 did not panic: %q", outcome)
	}
	// What the panic left on disk: the probe in flight and the slot running.
	s := w.checkpoint("crash_slot_state.json")
	if s.Attempting != "f" || s.AttemptingUnit == nil || *s.AttemptingUnit != 1 {
		t.Fatalf("in flight: %q unit %v, want f in slot 1 (B)", s.Attempting, s.AttemptingUnit)
	}
	w.reboot()
	st := w.run()
	if st.Result != ringVerified || !equalInts(st.SlotCulprit, []int{0, 1}) {
		t.Fatalf("result %q slot culprit %v, want verified [0 1] (A and B)", st.Result, st.SlotCulprit)
	}
	if got := w.checkpoint("crash_slot_state.json").CrashedAt["f"]; got != 1 {
		t.Errorf("crashed_at[f] = %d, want 1", got)
	}
	wantProbes(t, w.probes, []string{
		"1:3 2:3 CRASH", // step 0: the box went down in B; H never ran
		"2:3",           // step 1 anchored on B: B alone
		"12:6 CRASH",    // A+B merged (A+B is step 0's probe up to the panic)
		"1:5",
		"2:5",
		"12:6 CRASH", // verification
	})
}

// A program that hangs during a crash probe is ANOTHER bug: the process exits
// for a reboot (refusing to probe until there is one), and the next launch
// records the subset as not reproducing and goes on -- it is never re-run.
func TestRingCrashHangIsAnotherBugAndIsNotRetried(t *testing.T) {
	w := newCrashWorld(t, 1)
	w.crashes = crashesAfterA
	// H alone, as its own slot program, wedges the driver.
	w.hangsIn = func(i int, _ bool, p *prog.Prog) bool {
		return i == 0 && has(p, selH) && !has(p, selA) && len(p.Calls) == 3
	}
	if outcome, _ := w.launch(); outcome != "crash" {
		t.Fatalf("step 0 did not panic: %q", outcome)
	}
	w.reboot()
	outcome, msg := w.launch()
	if outcome != "exit" || !strings.Contains(msg, "HUNG") {
		t.Fatalf("H alone: %q %q, want an exit for the hang", outcome, msg)
	}
	n := len(w.probes)
	if outcome, msg := w.launch(); outcome != "exit" || !strings.Contains(msg, "has not rebooted") ||
		len(w.probes) != n {
		t.Fatalf("relaunch on the boot that hung: %q %q, %d new probes", outcome, msg, len(w.probes)-n)
	}
	if _, err := os.Stat(filepath.Join(w.job, "hang.syz")); err != nil {
		t.Errorf("the hung program was not saved: %v", err)
	}
	w.reboot()
	st := w.run()
	if st.Result != ringVerified || !equalInts(st.SlotCulprit, []int{0, 2}) {
		t.Fatalf("result %q slot culprit %v, want verified [0 2]", st.Result, st.SlotCulprit)
	}
	wantProbes(t, w.probes, []string{
		"1:3 2:3 3:3 CRASH",
		"3:3 HANG",      // k=0: another bug
		"1:3 3:3 CRASH", // after the reboot: k=1, the hung probe not re-run
		"13:6 CRASH",
		"1:5",
		"3:5",
		"13:6 CRASH",
	})
	if w.reboots != 5 {
		t.Errorf("%d reboots, want 5 (the hang costs one)", w.reboots)
	}
	s := w.checkpoint("crash_slot_state.json")
	if v, ok := s.Memo["4"]; !ok || v {
		t.Errorf("memo[4] = %v (present %v), want recorded as not reproducing", v, ok)
	}
	if len(s.OtherHangs) != 1 || s.OtherHangs[0].Mask != "4" || s.OtherHangs[0].Unit != 2 ||
		s.OtherHangs[0].Verifying || s.Hanging != "" {
		t.Errorf("other hangs %+v hanging %q", s.OtherHangs, s.Hanging)
	}
	if len(s.OtherCrashes) != 0 {
		t.Errorf("a hang was filed as another panic: %+v", s.OtherCrashes)
	}
}

// A culprit whose re-check hangs instead of crashing fails verification, once,
// on the next boot -- without touching the memo its search wrote.
func TestRingCrashHungRecheckFailsVerification(t *testing.T) {
	old := *flagCrashRing
	*flagCrashRing = true
	t.Cleanup(func() { *flagCrashRing = old })
	path := filepath.Join(t.TempDir(), "crash_merged_state.json")
	s := loadDdStateRing(path, 2, "p", kindCall, "r", nil)
	s.Memo["3"] = true
	s.noteOtherHang("3", 1, true)
	s.Hanging, s.HangingAt = "3", 1 // hung on a boot long gone
	if err := saveDdState(path, s); err != nil {
		t.Fatal(err)
	}
	got := loadDdStateRing(path, 2, "p", kindCall, "r", nil)
	if !slices.Equal(got.VerifyFailed, []string{"3"}) || !got.Memo["3"] || got.VerifiedCrash != "" {
		t.Errorf("verify_failed %v memo %v verified %q", got.VerifyFailed, got.Memo, got.VerifiedCrash)
	}
}

// Step 2 of a crash job drops the merged program's contract-inert calls (a call
// on an unproduced handle, a double close) before probing it; the slots
// themselves ran as fuzzed.
func TestRingCrashStaticReducesTheMergedProgram(t *testing.T) {
	w := newCrashWorld(t, 1)
	const inert = "0xbad1"
	h := "id=12\n" +
		"syz_IOServiceOpen(&AUTO='AppleSSE\\x00', 0x0, &AUTO=<r0=>0x0)\n" +
		"syz_IOConnectCallMethod(0x0, " + inert + ", &AUTO, 0x0, &AUTO, 0x0, &AUTO, &AUTO, &AUTO, &AUTO)\n" +
		"syz_IOConnectCallMethod(r0, " + selH + ", &AUTO, 0x0, &AUTO, 0x0, &AUTO, &AUTO, &AUTO, &AUTO)\n" +
		"syz_IOServiceClose(r0)\n" +
		"syz_IOServiceClose(r0)\n"
	if err := os.WriteFile(filepath.Join(w.ring, "slot_0002.syz"), []byte(h), 0644); err != nil {
		t.Fatal(err)
	}
	w.crashes = crashesAfterA
	st := w.run()
	if st.Result != ringVerified || st.Via != "merged" {
		t.Fatalf("result %q via %q, want verified via merged", st.Result, st.Via)
	}
	wantProbes(t, w.probes, []string{
		"1:3 2:3 3:5 CRASH", // the slots run as fuzzed, inert calls included
		"3:5",
		"1:3 3:5 CRASH",
		"13:6 CRASH", // merged: 8 calls, 2 dropped
		"1:5",
		"3:5",
		"13:6 CRASH",
	})
	for _, f := range []string{"crash_merged.syz", filepath.Base(st.Culprit)} {
		data, err := os.ReadFile(filepath.Join(w.job, f))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), inert) || strings.Count(string(data), "syz_IOServiceClose") != 2 {
			t.Errorf("%s still has the inert calls:\n%s", f, data)
		}
	}
}

// A crash job and a hang job never resume from each other's checkpoints: not
// the stage checkpoints (different files, and CrashRing / TargetHang in the
// identity), not the top-level state (its Kind), even in one directory.
func TestRingCrashAndHangCheckpointsAreIsolated(t *testing.T) {
	for _, crash := range crashRingMode.stageFiles() {
		if slices.Contains(hangRingMode.stageFiles(), crash) || crash == hangRingMode.state {
			t.Errorf("%s is a file of both modes", crash)
		}
	}

	// Stage level.
	oldCrash := *flagCrashRing
	t.Cleanup(func() { *flagCrashRing = oldCrash })
	withTargetHang(t)
	path := filepath.Join(t.TempDir(), "state.json")
	hang := &ddState{Kind: kindSlot, NUnits: 3, ProgHash: "r", RingHash: "r", TargetHang: true,
		Memo: map[string]bool{"7": true}}
	if err := saveDdState(path, hang); err != nil {
		t.Fatal(err)
	}
	*flagTargetHang, *flagCrashRing = false, true
	got := loadDdStateRing(path, 3, "r", kindSlot, "r", nil)
	if len(got.Memo) != 0 || !got.CrashRing || got.TargetHang {
		t.Errorf("a crash-ring stage reused a hang-ring checkpoint: %+v", got)
	}
	got.Memo["5"] = true
	if err := saveDdState(path, got); err != nil {
		t.Fatal(err)
	}
	*flagTargetHang, *flagCrashRing = true, false
	if got := loadDdStateRing(path, 3, "r", kindSlot, "r", nil); len(got.Memo) != 0 {
		t.Errorf("a hang-ring stage reused a crash-ring checkpoint: %v", got.Memo)
	}
	*flagTargetHang = false
	if got := loadDdStateRing(path, 3, "r", kindSlot, "r", nil); len(got.Memo) != 0 {
		t.Errorf("a plain crash search reused a crash-ring checkpoint: %v", got.Memo)
	}
	*flagCrashRing = true
	if got := loadDdStateRing(path, 3, "r", kindSlot, "r", nil); !got.Memo["5"] {
		t.Errorf("the crash-ring checkpoint was not resumed: %v", got.Memo)
	}
	*flagCrashRing = false

	// Job level: a finished hang job, then a crash job in the same dir, even
	// pointed at the hang job's own state file.
	w := newRingWorld(t, 1)
	w.hangs = hangsAfterA
	if st := w.run(); st.Result != ringVerified {
		t.Fatalf("hang job: %q", st.Result)
	}
	before := map[string][]byte{}
	for _, name := range ringStageFiles {
		before[name], _ = os.ReadFile(filepath.Join(w.job, name))
	}
	n := len(w.probes)
	cw := asCrash(w, "ring_hang.json")
	st := cw.run()
	if st.Kind != ringCrashKind || st.Result != ringNoRepro || len(w.probes) != n+1 {
		t.Errorf("crash job over a hang job's state: kind %q result %q, %d probes; want a fresh "+
			"ring-crash job (one probe, no-repro)", st.Kind, st.Result, len(w.probes)-n)
	}
	for name, data := range before {
		if now, _ := os.ReadFile(filepath.Join(w.job, name)); !bytes.Equal(now, data) {
			t.Errorf("the crash job changed the hang job's %s", name)
		}
	}
	// And back: the hang job's own checkpoints answer it again, without a probe.
	*flagCrashRing = false
	execSequence = w.exec
	if st := w.run(); st.Kind != ringHangKind || st.Result != ringVerified || len(w.probes) != n+1 {
		t.Errorf("hang job after the crash job: kind %q result %q, %d new probes", st.Kind, st.Result,
			len(w.probes)-n-1)
	}
}

// The real probe runner calls the send hook for each program, in order, before
// handing it out.
func TestSeqOnSendSeesEachProgramBeforeItIsSent(t *testing.T) {
	var sent []int
	setSeqOnSend(func(idx int) { sent = append(sent, idx) })
	t.Cleanup(func() { setSeqOnSend(nil) })
	src := newSeqSource([]*prog.Prog{{}, {}, {}}, flatrpc.ExecOpts{})
	for i := 0; i < 3; i++ {
		req := src.Next()
		if req == nil {
			t.Fatalf("program %d not handed out", i)
		}
		if !slices.Equal(sent, []int{0, 1, 2}[:i+1]) {
			t.Fatalf("after handing out program %d, the hook saw %v", i, sent)
		}
		if src.Next() != nil {
			t.Fatal("a second program out before the first returned")
		}
		req.Done(&queue.Result{Status: queue.Success})
	}
}

// After a panic the executing marker can be stale: it is written without fsync,
// so the box can go down in a program sent AFTER the one the marker names (here
// D, id 13, while the marker says H, id 12) -- what happened on vm2652-1 on
// 10/12, where every such job ended no-repro because the crashing slot was cut
// off. -crash-ring keeps every slot up to the newest; step 0 then finds the slot
// the box went down in and the job converges on it.
func TestRingCrashKeepsSlotsNewerThanAStaleMarker(t *testing.T) {
	w := newCrashWorld(t, 1)
	w.crashes = func(_ int, _ bool, p *prog.Prog) bool { return has(p, selD) }
	st := w.run()
	if st.Result != ringVerified || !equalInts(st.SlotCulprit, []int{3}) {
		t.Fatalf("result %q slot culprit %v, want verified [3] (D, newer than the marker); probes:\n%s",
			st.Result, st.SlotCulprit, strings.Join(w.probes, "\n"))
	}
	if st.HangID != 13 || len(st.Slots) != 4 {
		t.Errorf("H = %d over %d slots, want the newest slot (13) over all 4", st.HangID, len(st.Slots))
	}
	if got := w.checkpoint("crash_slot_state.json").CrashedAt["f"]; got != 3 {
		t.Errorf("crashed_at[f] = %d, want 3 (D)", got)
	}
	if !strings.Contains(st.BenchCall, "syz_IOConnectCallMethod") {
		t.Errorf("bench call %q", st.BenchCall)
	}
}

// The hang pipeline still trusts the marker: a hang leaves the kernel running,
// so the marker reaches the disk, and the slots behind it never ran.
func TestHangRingStillCutsAtTheMarker(t *testing.T) {
	tgt, err := prog.GetTarget("darwin", "amd64")
	if err != nil {
		t.Skipf("darwin target unavailable: %v", err)
	}
	w := newRingWorld(t, 1)
	entries, hid, _, err := loadHangRing(tgt, w.ring, true)
	if err != nil {
		t.Fatal(err)
	}
	if hid != 12 || len(entries) != 3 {
		t.Errorf("hang mode: H = %d over %d slots, want 12 over 3 (D queued behind)", hid, len(entries))
	}
	entries, hid, _, err = loadHangRing(tgt, w.ring, false)
	if err != nil {
		t.Fatal(err)
	}
	if hid != 13 || len(entries) != 4 {
		t.Errorf("crash mode: H = %d over %d slots, want 13 over 4", hid, len(entries))
	}
}

// A probe the executor could not run is retried; it is never a "no crash". On
// 10/12 a syz-ring-repro built without the executor's revision failed every
// session, and each crash-ring job ended no-repro on step 0 without a single
// program having run.
func TestRingCrashRetriesAProbeTheExecutorDidNotRun(t *testing.T) {
	w := newCrashWorld(t, 1)
	w.crashes = func(_ int, _ bool, p *prog.Prog) bool { return has(p, selH) }
	fails := 1
	inner := execSequence
	execSequence = func(tgt *prog.Target, progs []*prog.Prog) (seqResult, error) {
		if fails > 0 {
			fails--
			return seqResult{Hung: -1}, fmt.Errorf("aborting RPC server: mismatching revisions")
		}
		return inner(tgt, progs)
	}
	st := w.run()
	if st.Result != ringVerified {
		t.Fatalf("result %q, want verified after one retried executor failure", st.Result)
	}
}

func TestRingCrashUnrunProbeEndsTheLaunchWithoutAVerdict(t *testing.T) {
	w := newCrashWorld(t, 1)
	calls := 0
	execSequence = func(*prog.Target, []*prog.Prog) (seqResult, error) {
		calls++
		return seqResult{Hung: -1}, fmt.Errorf("aborting RPC server: mismatching revisions")
	}
	outcome, msg := w.launch()
	if outcome != "exit" || !strings.Contains(msg, "could not run probe") {
		t.Fatalf("outcome %q msg %q, want an exit for an unrun probe", outcome, msg)
	}
	if calls != maxProbeAttempts {
		t.Errorf("%d attempts, want %d", calls, maxProbeAttempts)
	}
	if st := w.state(); st.Result != "" {
		t.Errorf("result %q recorded for a probe that never ran", st.Result)
	}
	if s := w.checkpoint("crash_slot_state.json"); len(s.Memo) != 0 || s.Attempting != "" {
		t.Errorf("memo %v attempting %q, want nothing decided", s.Memo, s.Attempting)
	}
}
