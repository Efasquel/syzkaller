// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Ring-hang triage (-hang-ring): minimize a fuzzing hang over the ring buffer,
// not over the one program that wedged.
//
// A hang during fuzzing is declared on the program the executor reported
// starting (ring_buffer/executing, id=H). Triaging H alone found nothing in a
// real campaign: every hang ended "no repro", because the wedge needs state the
// earlier programs left in the driver. So a probe here is an ORDERED LIST of
// ring slots, run in ring order, each as its own program, all inside ONE fresh
// executor session (sequence.go) -- the way the fuzzer ran them, minus the slots
// that were not part of it. Probes are isolated from each other (a fresh session
// each); slots within a probe are not. A probe in which any program does not
// return within -prog_timeout is a positive (hang.go: memoized, the process
// exits for a reboot, the next launch resumes), and the slot that hung is kept
// with it (ddState.HungAt).
//
// Input: a ring dir holding slot_*.syz and the executing marker. Only slots up
// to and including H are used: the newer ones were queued behind H and never
// ran. Then:
//
//	step 0  replay every slot <= H as ONE probe. searchCulprit assumes the full
//	        set reproduces and never probes it, so this is required, not a
//	        courtesy. Clean -> result "no-repro" (terminal; the caller benches H
//	        as before). Hang -> positive (one reboot), and the slot that hung is
//	        the ANCHOR: normally H; if an earlier slot hung, the slots after it
//	        never ran, and the search re-anchors on the slot that did hang.
//	step 1  slot search (search.go: increasing cardinality up to -max_k in fixed
//	        lexicographic order, so a relaunch replays the same probes, then
//	        ddmin). The anchor is in every probe; the units are the slots
//	        before it, so k counts EXTRA slots and k=0 is the anchor alone
//	        (usually already known clean from fuzzing -- probed anyway, it is
//	        cheap). Subsets without the anchor are not searched: the anchor is
//	        the program that did not return. If a probe hangs at an earlier slot
//	        instead, that is recorded, and the culprit is cut after the slot
//	        that hung (the rest never ran). Checkpoint: slot_state.json.
//	step 2  merge the culprit slots, in ring order, into ONE program when it has
//	        <= 64 calls (maxExecCalls) and reduce its method calls (methods.go;
//	        opens and closes kept), probing the merged program first: merging
//	        keeps connections alive across what were program boundaries, so it
//	        need not hang. Checkpoint merged_state.json. If it does not hang, or
//	        is too big, reduce method calls ACROSS the slots instead: units are
//	        (slot, method call), probes keep the slot boundaries (separate
//	        programs, one session), opens and closes are kept. Checkpoint
//	        xcall_state.json. A culprit that is one program is written as .syz,
//	        else as a multi-slot file (multislot.go).
//	step 3  verification, as the existing hang mode does it: the final culprit
//	        must hang again, run on its own (never from the result cache); after
//	        the reboot its last positive costs, that is the first probe of the
//	        boot. When step 2 has nothing to reduce (no method calls, or over 64
//	        of them), the slot culprit itself is verified.
//
// Before step 0, the known-culprit fast path: a VERIFIED culprit from the result
// cache or -known_culprits whose slot programs appear in this ring as a
// subsequence (or which is itself one of the ring's programs) ends the job at
// once with result "known-culprit", so the caller benches that culprit.
//
// The answer is in -state (default <ring>/ring_hang.json, ringHangState):
// result "no-repro" | "known-culprit" | "verified" | "unverified", the culprit
// file and its format. Every stage file carries the ring hash in its identity,
// so a checkpoint from the one-slot hang triage, or another ring, is never
// reused.

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/prog"
)

var (
	flagHangRing = flag.Bool("hang-ring", false, "minimize a fuzzing HANG over the ring buffer: the "+
		"positional arg is a ring dir with slot_*.syz and the executing marker (id=H). A probe runs "+
		"ring slots in order, each as its own program, in one executor session. Replays every slot <= H "+
		"first (no hang -> result no-repro), then searches the slots with the one that hung, then "+
		"reduces method calls (merged into one program when it fits and still hangs, else across "+
		"slots) and verifies after a reboot. Implies -target_hang. Writes its answer to -state "+
		"(default <ring>/ring_hang.json) and the culprit to -culprit. Honors -result_cache, "+
		"-known_culprits, -max_k, -prog_timeout, -confirm_cmd. See ringhang.go")
	flagHangKnown = flag.Bool("hang-known", false, "offline: print, as one JSON line on stdout, the "+
		"verified hang culprit from -result_cache/-known_culprits that the ring dir (slots <= the "+
		"executing id) already holds -- {\"known\": true, \"id\": ..., \"program\": ...} -- or "+
		"{\"known\": false}. Runs nothing on device")
)

// Results of a -hang-ring job.
const (
	ringNoRepro    = "no-repro"
	ringKnown      = "known-culprit"
	ringVerified   = "verified"
	ringUnverified = "unverified"

	formatSyz       = "syz"
	formatMultiSlot = "multi-slot"
)

// Stage checkpoint files, next to -state.
var ringStageFiles = []string{"slot_state.json", "merged_state.json", "xcall_state.json"}

type ringSlot struct {
	ID    int    `json:"id"`
	Slot  string `json:"slot"`
	Hash  string `json:"hash"`
	Calls int    `json:"calls"`
}

// ringHangState is -hang-ring's top-level state (-state). The per-stage
// searches keep their own ddState checkpoints next to it (ringStageFiles).
type ringHangState struct {
	Kind     string     `json:"kind"`
	RingHash string     `json:"ring_hash"`
	HangID   int        `json:"hang_id"`
	Slots    []ringSlot `json:"slots"`
	// Skipped are slots <= H that cannot run (over maxExecCalls) and are left out.
	Skipped []string `json:"skipped,omitempty"`
	// Step is the stage in progress: slots, merged, xcall, verify-slots, done.
	Step string `json:"step"`
	// SlotCulprit is the step-1 answer, as indices into Slots.
	SlotCulprit []int `json:"slot_culprit,omitempty"`
	// Result is final once set (see the ring* constants); empty until then.
	Result  string        `json:"result,omitempty"`
	Culprit string        `json:"culprit,omitempty"`
	Format  string        `json:"format,omitempty"`
	Via     string        `json:"via,omitempty"` // merged | xcall | slots
	Known   *knownCulprit `json:"known_culprit,omitempty"`
	// Unpruned is the culprit as verified, before dead producers were removed;
	// set only when the pass removed something.
	Unpruned string `json:"unpruned,omitempty"`
	// BenchCall is the syscall the campaign benches for a culprit: its LAST
	// method/trap call (see benchCall). AsyncCalls are its async calls, which
	// make "the last call is the one that blocks" unsafe; AfterBench the calls
	// that follow the benched one (closes).
	BenchCall  string   `json:"bench_call,omitempty"`
	AsyncCalls []string `json:"async_calls,omitempty"`
	AfterBench []string `json:"after_bench,omitempty"`
}

// benchCall picks the call to bench for a culprit: its last method or trap
// call. In a 1-minimal culprit run sequentially, every call after the one that
// blocks would be removable, so the last call is the one that hangs; the
// earlier ones only set up state (and carry most of the coverage). An async
// call breaks that reasoning (a later call can run while it is still blocked),
// so they are reported for a warning. The calls after the benched one (closes,
// which the reductions never remove) are reported too.
func benchCall(items []seqItem) (name string, async, after []string) {
	for ii, it := range items {
		for ci, c := range it.p.Calls {
			if c.Props.Async {
				async = append(async, fmt.Sprintf("%s #%d", c.Meta.Name, ci))
			}
			if isConnectCall(c.Meta.Name) {
				name, after = c.Meta.Name, nil
			} else if name != "" && ii == len(items)-1 {
				after = append(after, c.Meta.Name)
			}
		}
		if ii < len(items)-1 {
			after = nil
		}
	}
	return name, async, after
}

const ringHangKind = "ring-hang"

// loadHangRing reads the ring and keeps the slots that ran up to the hang: ids
// <= H, H from the executing marker (the newest slot when there is none).
func loadHangRing(target *prog.Target, dir string) ([]slotEntry, int, []string, error) {
	entries, err := loadRingBuffer(target, dir)
	if err != nil {
		return nil, 0, nil, err
	}
	if len(entries) == 0 {
		return nil, 0, nil, fmt.Errorf("no valid programs in %s", dir)
	}
	hid, ok := readExecutingID(dir)
	if !ok {
		hid = entries[len(entries)-1].id
		log.Logf(0, "No executing marker in %s: taking the newest slot (id=%d) as the one that hung.",
			dir, hid)
	}
	var kept []slotEntry
	var skipped []string
	found := false
	for _, e := range entries {
		if e.id > hid {
			continue // queued behind the hang; never ran
		}
		if len(e.prog.Calls) > maxExecCalls {
			skipped = append(skipped, e.slot)
			continue
		}
		found = found || e.id == hid
		kept = append(kept, e)
	}
	if !found {
		return nil, 0, nil, fmt.Errorf("the hung program (id=%d) is not in %s (overwritten?)", hid, dir)
	}
	if len(kept) > 64 {
		kept = kept[len(kept)-64:] // a mask is 64 bits; a ring is 10 slots in practice
	}
	return kept, hid, skipped, nil
}

func readExecutingID(dir string) (int, bool) {
	data, err := os.ReadFile(filepath.Join(dir, "executing"))
	if err != nil {
		return 0, false
	}
	line := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
	if !strings.HasPrefix(line, "id=") {
		return 0, false
	}
	id, err := strconv.Atoi(line[3:])
	return id, err == nil
}

func slotHashes(entries []slotEntry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = progHash(e.prog)
	}
	return out
}

func slotLabel(e slotEntry) string { return fmt.Sprintf("id=%d %s", e.id, e.slot) }

func loadRingHangState(path string, entries []slotEntry, hid int, skipped []string) *ringHangState {
	hash := ringHash(entries)
	fresh := &ringHangState{Kind: ringHangKind, RingHash: hash, HangID: hid, Skipped: skipped}
	hashes := slotHashes(entries)
	for i, e := range entries {
		fresh.Slots = append(fresh.Slots, ringSlot{ID: e.id, Slot: e.slot, Hash: hashes[i],
			Calls: len(e.prog.Calls)})
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fresh
	}
	var s ringHangState
	if err := json.Unmarshal(data, &s); err != nil || s.Kind != ringHangKind || s.RingHash != hash {
		log.Logf(0, "%s is for another ring (or not a -hang-ring state): starting fresh", path)
		return fresh
	}
	return &s
}

func saveRingHangState(path string, s *ringHangState) {
	if err := atomicWriteJSON(path, s); err != nil {
		failf("checkpoint: %v", err)
	}
}

// slotReduction: units are the ring slots (bit i = entries[i]); a probe runs
// the selected slots in ring order, each as its own program, in one session.
func slotReduction(target *prog.Target, entries []slotEntry, ringHash string) reduction {
	n := len(entries)
	items := func(mask uint64) []seqItem {
		var out []seqItem
		for _, i := range setBits(mask) {
			out = append(out, seqItem{unit: i, name: slotLabel(entries[i]), p: entries[i].prog})
		}
		return out
	}
	return reduction{
		label:    kindSlot,
		n:        n,
		extract:  func(mask uint64) *prog.Prog { return concatItems(target, items(mask)) },
		programs: items,
		describe: func(i int) string {
			s := fmt.Sprintf("%s (%d calls)", slotLabel(entries[i]), len(entries[i].prog.Calls))
			if i == n-1 {
				s += " <- executing when the box hung"
			}
			return s
		},
		search:       slotSearch(n),
		searchProbes: 2,
		noVerify:     true,
		ringHash:     ringHash,
	}
}

// slotSearch is steps 0 and 1 (see the top of the file).
func slotSearch(n int) func(pred func(uint64) bool, st *ddState) uint64 {
	return func(pred func(uint64) bool, st *ddState) uint64 {
		full := fullMask(n)
		log.Logf(0, "Step 0: the whole ring up to the hang (%s) as one probe.", plural(n, "slot"))
		if !pred(full) {
			return 0
		}
		anchor := n - 1
		if j, ok := st.HungAt[maskKey(full)]; ok && j >= 0 && j < n {
			anchor = j
		}
		if anchor != n-1 {
			log.Logf(0, "The ring hung at slot %d, not at the slot that was executing during fuzzing "+
				"(%d): the slots after it never ran. Anchoring the search on slot %d.", anchor, n-1, anchor)
		}
		a := uint64(1) << uint(anchor)
		log.Logf(0, "Step 1: which earlier slots slot %d needs to hang (it is in every probe).", anchor)
		found := a
		if !pred(a) {
			found = a | searchCulprit(anchor, *flagMaxK, func(m uint64) bool { return pred(m | a) })
		}
		return truncateAtHang(found, st)
	}
}

// truncateAtHang drops the slots after the one a positive probe hung in: they
// never ran, so they are not part of what hangs.
func truncateAtHang(mask uint64, st *ddState) uint64 {
	j, ok := st.HungAt[maskKey(mask)]
	if !ok || j < 0 || j >= 63 {
		return mask
	}
	if cut := mask & fullMask(j+1); cut != 0 {
		return cut
	}
	return mask
}

// fullFirst probes the full set (it is not known to reproduce: merging, or a
// fresh stage, changed what runs), then searches as usual.
func fullFirst(n int) func(pred func(uint64) bool, st *ddState) uint64 {
	return func(pred func(uint64) bool, _ *ddState) uint64 {
		if !pred(fullMask(n)) {
			return 0
		}
		return searchCulprit(n, *flagMaxK, pred)
	}
}

// xcallUnit is one method call of a culprit slot: slot indexes sel, call indexes
// that slot's program.
type xcallUnit struct {
	slot int
	call int
}

// xcallReduction reduces method calls across the culprit slots while keeping
// them separate programs. Units are (slot, method call); opens and closes stay.
func xcallReduction(target *prog.Target, sel []slotEntry, slotIdx []int, ringHash string) (reduction, error) {
	var units []xcallUnit
	methods := make([][]int, len(sel))
	for si, e := range sel {
		methods[si] = identifyMethodCalls(e.prog)
		for _, c := range methods[si] {
			units = append(units, xcallUnit{slot: si, call: c})
		}
	}
	if len(units) == 0 {
		return reduction{}, fmt.Errorf("no method calls to reduce")
	}
	if len(units) > 64 {
		return reduction{}, fmt.Errorf("%d method calls, more than a 64-bit mask can index", len(units))
	}
	items := func(mask uint64) []seqItem {
		var out []seqItem
		bit := 0
		for si, e := range sel {
			var sub uint64
			for j := range methods[si] {
				if mask&(uint64(1)<<uint(bit)) != 0 {
					sub |= uint64(1) << uint(j)
				}
				bit++
			}
			p := extractMethodCalls(e.prog, methods[si], sub)
			if len(p.Calls) == 0 {
				continue
			}
			out = append(out, seqItem{unit: slotIdx[si], name: slotLabel(e), p: p})
		}
		return out
	}
	return reduction{
		label:    kindXCall,
		n:        len(units),
		extract:  func(mask uint64) *prog.Prog { return concatItems(target, items(mask)) },
		programs: items,
		describe: func(i int) string {
			u := units[i]
			return fmt.Sprintf("%s: %s", slotLabel(sel[u.slot]), describeCall(sel[u.slot].prog.Calls[u.call], u.call))
		},
		search:       fullFirst(len(units)),
		searchProbes: 1,
		ringHash:     ringHash,
	}, nil
}

// mergedReduction is the call-level reduction of the culprit slots merged into
// one program, probing the merged program first.
func mergedReduction(merged *prog.Prog, ringHash string) (reduction, error) {
	red, err := callReduction(merged)
	if err != nil {
		return red, err
	}
	red.search = fullFirst(red.n)
	red.searchProbes = 1
	red.ringHash = ringHash
	return red, nil
}

func runHangRing(target *prog.Target, dir string) error {
	*flagTargetHang = true
	entries, hid, skipped, err := loadHangRing(target, dir)
	if err != nil {
		return err
	}
	statePath := *flagState
	if statePath == "" {
		statePath = filepath.Join(dir, "ring_hang.json")
	}
	jdir := filepath.Dir(statePath)
	culpritPath := *flagCulprit
	if culpritPath == "" {
		culpritPath = filepath.Join(jdir, "culprit.syz")
	}
	rh := loadRingHangState(statePath, entries, hid, skipped)
	log.Logf(0, "Ring hang: %s up to the hung program id=%d (state %s).", plural(len(entries), "slot"),
		hid, statePath)
	for _, s := range skipped {
		log.Logf(0, "  %s is over the executor's %d-call limit and cannot run; left out.", s, maxExecCalls)
	}
	if rh.Result != "" {
		logRingResult(rh)
		return nil
	}
	// A hang from this boot, in any stage, still holds the device.
	for _, name := range ringStageFiles {
		if s := readDdState(filepath.Join(jdir, name)); s != nil && s.Hanging != "" && !rebootedSince(s.HangingAt) {
			failf("%s: subset %s hung on this boot and the box has not rebooted since; the "+
				"coverage device is still held. Reboot, then relaunch.", name, s.Hanging)
		}
	}
	if k := matchKnownCulprit(loadKnownCulprits(), slotHashes(entries)); k != nil {
		rh.Result, rh.Known, rh.Culprit, rh.Format, rh.Step = ringKnown, k, k.Program, k.Format, "done"
		rh.BenchCall, rh.AsyncCalls = k.BenchCall, k.AsyncCalls
		saveRingHangState(statePath, rh)
		logRingResult(rh)
		return nil
	}

	stage := func(name string) (string, string) {
		base := strings.TrimSuffix(name, "_state.json")
		return filepath.Join(jdir, name), filepath.Join(jdir, base+"_culprit.syz")
	}
	// Steps 0 and 1.
	if rh.Step == "" {
		rh.Step = "slots"
		saveRingHangState(statePath, rh)
	}
	slotRed := slotReduction(target, entries, rh.RingHash)
	slotState, slotCulprit := stage("slot_state.json")
	res, err := minimizeStage(target, rh.RingHash, slotState, slotCulprit, slotRed)
	if err != nil {
		return err
	}
	if res.noRepro {
		rh.Result, rh.Step = ringNoRepro, "done"
		saveRingHangState(statePath, rh)
		logRingResult(rh)
		return nil
	}
	rh.SlotCulprit = setBits(res.minimal)
	var sel []slotEntry
	for _, i := range rh.SlotCulprit {
		sel = append(sel, entries[i])
	}
	log.Logf(0, "Slot culprit: %s %v.", plural(len(sel), "slot"), rh.SlotCulprit)

	// Step 2a: one merged program, when it fits and still hangs.
	merged := concatItems(target, slotRed.probeItems(res.minimal))
	if len(merged.Calls) > maxExecCalls {
		log.Logf(0, "Merged, the culprit slots are %d calls, over the executor's %d: reducing across "+
			"slots instead.", len(merged.Calls), maxExecCalls)
	} else if red, err := mergedReduction(merged, rh.RingHash); err != nil {
		log.Logf(0, "Merged culprit: %v; reducing across slots instead.", err)
	} else {
		if err := atomicWriteFile(filepath.Join(jdir, "merged.syz"), merged.Serialize()); err != nil {
			return err
		}
		rh.Step = "merged"
		saveRingHangState(statePath, rh)
		st, cp := stage("merged_state.json")
		mres, err := minimizeStage(target, progHash(merged), st, cp, red)
		if err != nil {
			return err
		}
		if !mres.noRepro {
			return finishRing(statePath, culpritPath, rh, red, mres, "merged", entries)
		}
		log.Logf(0, "The merged program does NOT hang: merging keeps connections alive across what "+
			"were program boundaries. Reducing method calls across the slots instead.")
	}

	// Step 2b: method calls across slots, slot boundaries kept.
	if red, err := xcallReduction(target, sel, rh.SlotCulprit, rh.RingHash); err != nil {
		log.Logf(0, "Cross-slot call reduction: %v.", err)
	} else {
		rh.Step = "xcall"
		saveRingHangState(statePath, rh)
		st, cp := stage("xcall_state.json")
		xres, err := minimizeStage(target, probeKey(itemProgs(red.probeItems(fullMask(red.n)))), st, cp, red)
		if err != nil {
			return err
		}
		if !xres.noRepro {
			return finishRing(statePath, culpritPath, rh, red, xres, "xcall", entries)
		}
		// The slot culprit, run again as the first stage of its own, did not
		// hang: it hung once, during the search. A lead, not a proof.
		log.Logf(0, "The slot culprit did not hang again on its own.")
		rh.Result, rh.Via, rh.Step = ringUnverified, "slots", "done"
		return writeRingCulprit(statePath, culpritPath, rh, slotRed, res.minimal, entries)
	}

	// Step 3 for the slot culprit itself: nothing smaller to reduce to.
	rh.Step = "verify-slots"
	saveRingHangState(statePath, rh)
	slotRed.noVerify = false
	vres, err := minimizeStage(target, rh.RingHash, slotState, slotCulprit, slotRed)
	if err != nil {
		return err
	}
	return finishRing(statePath, culpritPath, rh, slotRed, vres, "slots", entries)
}

func itemProgs(items []seqItem) []*prog.Prog {
	out := make([]*prog.Prog, len(items))
	for i, it := range items {
		out[i] = it.p
	}
	return out
}

// finishRing records a stage's verified-or-not answer as the job's result.
func finishRing(statePath, culpritPath string, rh *ringHangState, red reduction,
	res stageResult, via string, entries []slotEntry) error {
	rh.Result, rh.Via, rh.Step = ringUnverified, via, "done"
	if res.verified {
		rh.Result = ringVerified
	}
	return writeRingCulprit(statePath, culpritPath, rh, red, res.minimal, entries)
}

func writeRingCulprit(statePath, culpritPath string, rh *ringHangState, red reduction,
	mask uint64, entries []slotEntry) error {
	items := red.probeItems(mask)
	// The last pass: drop producers nobody uses (prune.go). Pure dead code, so
	// no probe; the program as verified is kept beside the culprit.
	pruned, notes := pruneItems(items)
	for _, n := range notes {
		log.Logf(0, "Dead producers: %s", n)
	}
	if len(pruned) > 0 && !bytes.Equal(renderItems(pruned), renderItems(items)) {
		unpruned := strings.TrimSuffix(culpritPath, ".syz") + "_unpruned.syz"
		if err := atomicWriteFile(unpruned, renderItems(items)); err != nil {
			return fmt.Errorf("write culprit: %w", err)
		}
		rh.Unpruned = unpruned
		items = pruned
	}
	if err := atomicWriteFile(culpritPath, renderItems(items)); err != nil {
		return fmt.Errorf("write culprit: %w", err)
	}
	rh.Culprit, rh.Format = culpritPath, formatSyz
	if len(items) > 1 {
		rh.Format = formatMultiSlot
	}
	rh.BenchCall, rh.AsyncCalls, rh.AfterBench = benchCall(items)
	saveRingHangState(statePath, rh)
	if rh.Result == ringVerified {
		abs, _ := filepath.Abs(culpritPath)
		k := knownCulprit{Program: abs, Format: rh.Format, Job: jobID(), At: gateNow(),
			BenchCall: rh.BenchCall, AsyncCalls: rh.AsyncCalls}
		for _, i := range rh.SlotCulprit {
			k.SlotHashes = append(k.SlotHashes, rh.Slots[i].Hash)
		}
		if len(items) == 1 {
			k.MergedHash = progHash(items[0].p)
		}
		k.ID = seqKey(append(append([]string{}, k.SlotHashes...), k.MergedHash))[:12]
		activeCache().addCulprit(k)
	}
	logRingResult(rh)
	return nil
}

func logRingResult(rh *ringHangState) {
	log.Logf(0, "")
	switch rh.Result {
	case ringNoRepro:
		log.Logf(0, "Ring hang: NO REPRO -- the ring up to the hung program, replayed as fuzzed, did not hang.")
	case ringKnown:
		log.Logf(0, "Ring hang: KNOWN CULPRIT %s (from job %s) is in this ring: %s",
			rh.Known.ID, rh.Known.Job, rh.Known.Program)
	case ringVerified:
		log.Logf(0, "Ring hang: VERIFIED culprit (%s, via %s): %s", rh.Format, rh.Via, rh.Culprit)
		log.Logf(0, "  bench: %s (its last call)", rh.BenchCall)
		if len(rh.AsyncCalls) > 0 {
			log.Logf(0, "  WARNING: async call(s) %v: the last call need not be the one that blocks",
				rh.AsyncCalls)
		}
	case ringUnverified:
		log.Logf(0, "Ring hang: culprit NOT verified -- it hung during the search but not again on "+
			"its own (%s, via %s): %s", rh.Format, rh.Via, rh.Culprit)
	}
}

// runHangKnown is -hang-known: the known-culprit fast path, offline, as JSON.
func runHangKnown(target *prog.Target, dir string) error {
	entries, _, _, err := loadHangRing(target, dir)
	if err != nil {
		return err
	}
	out := map[string]any{"known": false}
	if k := matchKnownCulprit(loadKnownCulprits(), slotHashes(entries)); k != nil {
		out = map[string]any{"known": true, "id": k.ID, "program": k.Program, "format": k.Format,
			"job": k.Job, "bench_call": k.BenchCall, "async_calls": k.AsyncCalls}
	}
	data, err := json.Marshal(out)
	if err != nil {
		return err
	}
	fmt.Println(string(data))
	return nil
}
