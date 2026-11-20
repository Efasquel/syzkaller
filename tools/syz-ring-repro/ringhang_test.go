// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/syzkaller/prog"
)

// Selectors that mark which slot a call came from. The fake kernel below keys
// its hang on them, so a probe is judged by what actually ran.
const (
	selA = "0xaaa1" // the slot that leaves state behind
	selB = "0xaaa2" // an innocent slot
	selH = "0xaaa3" // the slot executing when fuzzing hung
	selD = "0xaaa4" // queued behind the hang; never ran
)

func slotProg(sel string, methods int) string {
	var b strings.Builder
	b.WriteString("syz_IOServiceOpen(&AUTO='AppleSSE\\x00', 0x0, &AUTO=<r0=>0x0)\n")
	for i := 0; i < methods; i++ {
		s := "0x0"
		if i == methods/2 {
			s = sel
		}
		fmt.Fprintf(&b, "syz_IOConnectCallMethod(r0, %s, &AUTO, 0x0, &AUTO, 0x0, &AUTO, &AUTO, &AUTO, &AUTO)\n", s)
	}
	b.WriteString("syz_IOServiceClose(r0)\n")
	return b.String()
}

type exitSignal struct{ msg string }

// ringWorld is a fake box: a ring dir, a kernel whose hang rule is set per test,
// a boot clock, and the launches/reboots of a -hang-ring job.
type ringWorld struct {
	t       *testing.T
	tgt     *prog.Target
	ring    string
	job     string
	hangs   func(seenA, hasA, hasH bool) bool
	now     float64
	boot    float64
	probes  []string // one line per device probe: the selectors of its programs
	reboots int
}

func newRingWorld(t *testing.T, methods int) *ringWorld {
	tgt, err := prog.GetTarget("darwin", "amd64")
	if err != nil {
		t.Skipf("darwin target unavailable: %v", err)
	}
	w := &ringWorld{t: t, tgt: tgt, now: 1000, boot: 1}
	root := t.TempDir()
	w.ring = filepath.Join(root, "ring_buffer")
	if err := os.MkdirAll(w.ring, 0755); err != nil {
		t.Fatal(err)
	}
	for i, sel := range []string{selA, selB, selH, selD} {
		data := fmt.Sprintf("id=%d\n%s", 10+i, slotProg(sel, methods))
		if err := os.WriteFile(filepath.Join(w.ring, fmt.Sprintf("slot_%04d.syz", i)), []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(w.ring, "executing"), []byte("id=12\n"), 0644); err != nil {
		t.Fatal(err)
	}
	w.newJob(filepath.Join(root, "t1"))

	saved := []func(){}
	keep := func(restore func()) { saved = append(saved, restore) }
	oldExec, oldFail, oldBoot, oldClock := execSequence, failf, bootEpochSource, clockSource
	keep(func() { execSequence, failf, bootEpochSource, clockSource = oldExec, oldFail, oldBoot, oldClock })
	for _, f := range []*string{flagState, flagCulprit, flagResultCache, flagJobID, flagKnownCulprits} {
		f, v := f, *f
		keep(func() { *f = v })
	}
	oldHang := *flagTargetHang
	keep(func() { *flagTargetHang = oldHang })
	t.Cleanup(func() {
		for _, r := range saved {
			r()
		}
	})
	execSequence = w.exec
	failf = func(msg string, args ...any) { panic(exitSignal{fmt.Sprintf(msg, args...)}) }
	bootEpochSource = func() float64 { return w.boot }
	clockSource = func() float64 { w.now++; return w.now }
	return w
}

func (w *ringWorld) newJob(dir string) {
	w.job = dir
	if err := os.MkdirAll(dir, 0755); err != nil {
		w.t.Fatal(err)
	}
	*flagState = filepath.Join(dir, "ring_hang.json")
	*flagCulprit = filepath.Join(dir, "culprit.syz")
	*flagJobID = filepath.Base(dir)
}

func (w *ringWorld) exec(_ *prog.Target, progs []*prog.Prog) (seqResult, error) {
	seenA := false
	var desc []string
	for i, p := range progs {
		s := string(p.Serialize())
		hasA, hasH := strings.Contains(s, selA), strings.Contains(s, selH)
		var marks []string
		for _, sel := range []string{selA, selB, selH, selD} {
			if strings.Contains(s, sel) {
				marks = append(marks, sel[len(sel)-1:])
			}
		}
		desc = append(desc, strings.Join(marks, "")+fmt.Sprintf(":%d", len(p.Calls)))
		if w.hangs(seenA, hasA, hasH) {
			w.probes = append(w.probes, strings.Join(desc, " ")+" HANG")
			return seqResult{Ran: i, Hung: i}, errProgHang
		}
		seenA = seenA || hasA
	}
	w.probes = append(w.probes, strings.Join(desc, " "))
	return seqResult{Ran: len(progs), Hung: -1}, nil
}

// launch runs the job once; true when it exited for a reboot (a hang).
func (w *ringWorld) launch() (exited bool, msg string) {
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(exitSignal)
			if !ok {
				panic(r)
			}
			exited, msg = true, e.msg
		}
	}()
	if err := runHangRing(w.tgt, w.ring); err != nil {
		w.t.Fatalf("runHangRing: %v", err)
	}
	return false, ""
}

func (w *ringWorld) reboot() {
	w.reboots++
	w.now++
	w.boot = w.now
}

// run relaunches the job, rebooting after every hang, until it finishes.
func (w *ringWorld) run() *ringHangState {
	for i := 0; i < 20; i++ {
		exited, msg := w.launch()
		if !exited {
			return w.state()
		}
		if !strings.Contains(msg, "HUNG") {
			w.t.Fatalf("launch %d exited without a hang: %s", i, msg)
		}
		w.reboot()
	}
	w.t.Fatalf("did not finish in 20 launches; probes:\n%s", strings.Join(w.probes, "\n"))
	return nil
}

func (w *ringWorld) state() *ringHangState {
	var s ringHangState
	data, err := os.ReadFile(*flagState)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := json.Unmarshal(data, &s); err != nil {
		w.t.Fatal(err)
	}
	return &s
}

// The hang needs slot A to have run first, in the same session -- in the same
// program counts too, so merging keeps it.
func hangsAfterA(seenA, hasA, hasH bool) bool { return hasH && (seenA || hasA) }

// The hang needs slot A to have run as an EARLIER program: merged, it does not
// hang (merging changes what the driver sees).
func hangsAfterEarlierA(seenA, _, hasH bool) bool { return hasH && seenA }

// The full pipeline when the merged program still hangs: step 0 replays slots
// A B H (not D, queued behind the hang), step 1 tries H alone, then A+H; step 2
// merges A+H and reduces its method calls; step 3 verifies after a reboot. Four
// reboots: the ring, the slot culprit, the merged program, the verification.
func TestRingHangMergedPath(t *testing.T) {
	w := newRingWorld(t, 1)
	w.hangs = hangsAfterA
	st := w.run()
	if st.Result != ringVerified || st.Via != "merged" || st.Format != formatSyz {
		t.Fatalf("result %q via %q format %q, want verified via merged as syz", st.Result, st.Via, st.Format)
	}
	if !equalInts(st.SlotCulprit, []int{0, 2}) {
		t.Errorf("slot culprit %v, want [0 2] (A and H)", st.SlotCulprit)
	}
	want := []string{
		"1:3 2:3 3:3 HANG", // step 0: the ring up to H, D left out
		"3:3",              // step 1, k=0: H alone
		"1:3 3:3 HANG",     // k=1: A + H
		"13:6 HANG",        // step 2: A+H merged into one program
		"1:5",              // A's method only
		"3:5",              // H's method only
		"13:6 HANG",        // step 3: verification
	}
	if strings.Join(w.probes, "|") != strings.Join(want, "|") {
		t.Errorf("probes:\n%s\nwant:\n%s", strings.Join(w.probes, "\n"), strings.Join(want, "\n"))
	}
	if w.reboots != 4 {
		t.Errorf("%d reboots, want 4", w.reboots)
	}
	if st.BenchCall != "syz_IOConnectCallMethod" || len(st.AsyncCalls) != 0 ||
		strings.Join(st.AfterBench, ",") != "syz_IOServiceClose" {
		t.Errorf("bench %q async %v after %v", st.BenchCall, st.AsyncCalls, st.AfterBench)
	}
	data, err := os.ReadFile(st.Culprit)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), multiSlotMarker) || !strings.Contains(string(data), selA) ||
		!strings.Contains(string(data), selH) {
		t.Errorf("culprit is not the merged A+H program:\n%s", data)
	}
	// The measured cost of a positive is on the slot checkpoint.
	s := readDdState(filepath.Join(w.job, "slot_state.json"))
	if s == nil || s.HangProbes == 0 || s.HangMs < int64(*flagProgTimeout)*1000 {
		t.Errorf("hang cost not recorded: %+v", s)
	}
	// A finished job answers from its state without probing.
	n := len(w.probes)
	if exited, _ := w.launch(); exited || len(w.probes) != n {
		t.Error("a finished job probed again")
	}
}

// When the merged program does not hang, calls are reduced across the slots,
// which stay separate programs, and the culprit is a multi-slot file.
func TestRingHangCrossSlotFallback(t *testing.T) {
	w := newRingWorld(t, 1)
	w.hangs = hangsAfterEarlierA
	st := w.run()
	if st.Result != ringVerified || st.Via != "xcall" || st.Format != formatMultiSlot {
		t.Fatalf("result %q via %q format %q, want verified via xcall as multi-slot",
			st.Result, st.Via, st.Format)
	}
	if got := w.probes[3]; got != "13:6" {
		t.Errorf("step 2 probe = %q, want the merged program, clean", got)
	}
	data, err := os.ReadFile(st.Culprit)
	if err != nil {
		t.Fatal(err)
	}
	items, err := parseMultiSlot(w.tgt, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || !strings.Contains(items[0].name, "id=10") || !strings.Contains(items[1].name, "id=12") {
		t.Errorf("multi-slot culprit sections = %+v", items)
	}
}

// A merged culprit over the executor's 64-call limit is not tried as one
// program; with more than 64 method calls there is no cross-slot reduction
// either, so the slot culprit itself is verified and is the answer.
func TestRingHangTooLargeToMergeVerifiesTheSlots(t *testing.T) {
	w := newRingWorld(t, 35)
	w.hangs = hangsAfterEarlierA
	st := w.run()
	if st.Result != ringVerified || st.Via != "slots" || st.Format != formatMultiSlot {
		t.Fatalf("result %q via %q format %q, want verified via slots", st.Result, st.Via, st.Format)
	}
	for _, p := range w.probes {
		if strings.HasPrefix(p, "13:") {
			t.Errorf("a merged program over the limit was run: %s", p)
		}
	}
}

// Step 0 clean: the ring as fuzzed does not hang, so the job ends no-repro on
// its first launch, without a reboot.
func TestRingHangStepZeroNoRepro(t *testing.T) {
	w := newRingWorld(t, 1)
	w.hangs = func(bool, bool, bool) bool { return false }
	st := w.run()
	if st.Result != ringNoRepro {
		t.Fatalf("result = %q, want no-repro", st.Result)
	}
	if len(w.probes) != 1 || w.reboots != 0 {
		t.Errorf("%d probes, %d reboots; want only step 0, no reboot", len(w.probes), w.reboots)
	}
}

// A relaunch on the boot that hung refuses to probe: every probe would time
// out on the held device, and here a timeout is a positive.
func TestRingHangRefusesOnTheBootThatHung(t *testing.T) {
	w := newRingWorld(t, 1)
	w.hangs = hangsAfterA
	if exited, _ := w.launch(); !exited {
		t.Fatal("step 0 did not hang")
	}
	n := len(w.probes)
	exited, msg := w.launch()
	if !exited || !strings.Contains(msg, "has not rebooted") {
		t.Fatalf("relaunch on the same boot: exited=%v %q", exited, msg)
	}
	if len(w.probes) != n {
		t.Error("probed on a wedged boot")
	}
}

// When an EARLIER slot is the one that hangs, the search anchors on it and the
// slots after it (which never ran) are not part of the culprit.
func TestRingHangReanchorsOnTheSlotThatHung(t *testing.T) {
	w := newRingWorld(t, 1)
	// B hangs once A ran before it; H is innocent.
	hangB := func(progs []*prog.Prog) (seqResult, error) {
		seenA := false
		for i, p := range progs {
			s := string(p.Serialize())
			if strings.Contains(s, selB) && seenA {
				w.probes = append(w.probes, "HANG@B")
				return seqResult{Ran: i, Hung: i}, errProgHang
			}
			seenA = seenA || strings.Contains(s, selA)
		}
		w.probes = append(w.probes, "clean")
		return seqResult{Ran: len(progs), Hung: -1}, nil
	}
	execSequence = func(_ *prog.Target, progs []*prog.Prog) (seqResult, error) { return hangB(progs) }
	st := w.run()
	if !equalInts(st.SlotCulprit, []int{0, 1}) {
		t.Errorf("slot culprit %v, want [0 1] (A and B)", st.SlotCulprit)
	}
	if st.Result != ringVerified {
		t.Errorf("result = %q, want verified", st.Result)
	}
}

// The result cache across jobs: a second job on the same ring reuses every hang
// the first one paid a reboot for, re-runs every clean probe (clean results are
// not trusted across jobs), and still verifies on device. Only the
// verification reboots.
func TestRingHangCacheReusesPositivesNotCleans(t *testing.T) {
	w := newRingWorld(t, 1)
	w.hangs = hangsAfterA
	cache := filepath.Join(filepath.Dir(w.job), "hang_probe_cache.json")
	*flagResultCache = cache
	w.run()
	first := w.reboots
	// Forget the verified culprit, keep the probe results.
	d := readCacheData(cache)
	if len(d.Culprits) != 1 {
		t.Fatalf("culprits recorded = %d, want 1", len(d.Culprits))
	}
	d.Culprits = nil
	if err := atomicWriteJSON(cache, d); err != nil {
		t.Fatal(err)
	}
	w.probes, w.reboots = nil, 0
	w.newJob(filepath.Join(filepath.Dir(w.job), "t2"))
	st := w.run()
	if st.Result != ringVerified {
		t.Fatalf("second job: %q", st.Result)
	}
	if w.reboots != 1 {
		t.Errorf("second job rebooted %d times (first: %d), want 1: only verification", w.reboots, first)
	}
	want := []string{"3:3", "1:5", "3:5", "13:6 HANG"} // cleans re-run, then the verification
	if strings.Join(w.probes, "|") != strings.Join(want, "|") {
		t.Errorf("second job probes:\n%s\nwant:\n%s", strings.Join(w.probes, "\n"), strings.Join(want, "\n"))
	}
}

// With the verified culprit in the cache, a later hang whose ring holds the
// culprit's slots stops before step 0: "known culprit", nothing probed.
func TestRingHangKnownCulpritFastPath(t *testing.T) {
	w := newRingWorld(t, 1)
	w.hangs = hangsAfterA
	*flagResultCache = filepath.Join(filepath.Dir(w.job), "hang_probe_cache.json")
	first := w.run()
	w.probes = nil
	w.newJob(filepath.Join(filepath.Dir(w.job), "t2"))
	st := w.run()
	if st.Result != ringKnown || st.Known == nil || st.Culprit != first.Culprit ||
		st.BenchCall != first.BenchCall {
		t.Fatalf("second job = %+v, want the first job's culprit as known", st)
	}
	if len(w.probes) != 0 {
		t.Errorf("the fast path probed: %v", w.probes)
	}
	// The offline check says the same, as JSON on stdout.
	out := captureStdout(t, func() {
		if err := runHangKnown(w.tgt, w.ring); err != nil {
			t.Fatal(err)
		}
	})
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil || got["known"] != true ||
		got["program"] != first.Culprit || got["bench_call"] != "syz_IOConnectCallMethod" {
		t.Errorf("-hang-known printed %q", out)
	}
}

// A checkpoint the one-slot hang triage wrote (Kind call, no ring hash) or one
// for another ring is never reused by a ring stage.
func TestRingStageCheckpointIdentity(t *testing.T) {
	withTargetHang(t)
	path := filepath.Join(t.TempDir(), "merged_state.json")
	old := &ddState{Kind: kindCall, NUnits: 2, ProgHash: "p", TargetHang: true,
		Memo: map[string]bool{"1": true}}
	if err := saveDdState(path, old); err != nil {
		t.Fatal(err)
	}
	if got := loadDdStateRing(path, 2, "p", kindCall, "ring1", nil); len(got.Memo) != 0 {
		t.Errorf("a single-slot checkpoint was reused by a ring stage: %v", got.Memo)
	}
	s := loadDdStateRing(path, 2, "p", kindSlot, "ring1", nil)
	s.Memo["3"] = true
	if err := saveDdState(path, s); err != nil {
		t.Fatal(err)
	}
	if got := loadDdStateRing(path, 2, "p", kindSlot, "ring2", nil); len(got.Memo) != 0 {
		t.Errorf("another ring's checkpoint was reused: %v", got.Memo)
	}
	if got := loadDdStateRing(path, 2, "p", kindSlot, "ring1", nil); !got.Memo["3"] {
		t.Errorf("the same ring's checkpoint was not resumed: %v", got.Memo)
	}
	if got := loadDdState(path, 2, "p", kindCall); len(got.Memo) != 0 {
		t.Errorf("a ring checkpoint was reused by a single-program stage: %v", got.Memo)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = wr
	fn()
	os.Stdout = old
	wr.Close()
	data := make([]byte, 1<<16)
	n, _ := r.Read(data)
	return strings.TrimSpace(string(data[:n]))
}
