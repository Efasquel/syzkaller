// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Hang-target minimization (-target_hang): the same crash-safe search as a crash
// minimization, with the predicate turned around to ask "does this subset HANG?".
//
// A program that wedges a kernel thread during fuzzing leaves the executor in
// uninterruptible sleep holding the coverage device. Without this mode the only
// response is to bench the whole program, which disables selectors that happened
// to share it with the one that hangs. The search engine (search.go, ddmin.go)
// does not care what "reproduces" means, so only the predicate and the recovery
// of a pending probe change:
//
//	probe returns            negative, memo false, the search goes on in-process
//	probe hangs (-prog_timeout)  POSITIVE. The executor is wedged and nothing else
//	                         can run on this boot, so the mask is checkpointed as
//	                         a positive (memo true) together with Hanging, and the
//	                         process exits non-zero for the caller to reboot. The
//	                         next launch replays the memo and continues past it.
//	probe panics the box     a different bug, recovered on the next boot as memo
//	                         false; with -confirm_cmd its signature is recorded in
//	                         OtherCrashes and its program saved, as with
//	                         -target_sig's "other".
//
// The positive is memoized at the moment of the hang rather than on the next
// boot: the process observed it directly (unlike a panic, which only the
// checkpoint survives), so there is nothing left to learn from the reboot. What
// the reboot is needed for is the device, and that is enforced separately: a
// launch that finds a Hanging mask from THIS boot refuses to probe, because
// every probe on a wedged device times out, and in this mode a timeout is a
// positive -- the search would "find" a culprit made of whatever it tried next.
//
// Verification is the same as for a crash: the culprit runs on its own, and a
// hang there is the confirmation (VerifiedCrash, despite the name). It costs one
// more reboot. A culprit that returns on its own failed verification, exactly as
// a crash culprit that does not panic alone.
//
// Cost: the search is the increasing-cardinality enumeration of search.go, whose
// point is that only the answer is a positive. For a hang every positive is a
// reboot, so a culprit found by enumeration costs one reboot to find and one to
// verify, per stage.

package main

import (
	"slices"
	"strconv"
	"strings"

	"github.com/google/syzkaller/pkg/log"
)

// hangGateSig is the target signature a hang search hands its crash gate. No
// panic report fingerprints to it (signatures are hex hashes), so the confirm
// command answers "other <sig>" for any panic it can read and "none" otherwise,
// which is all a hang search needs to know: which bug a panic was.
const hangGateSig = "target-hang"

// hangGate is the crash gate of a -target_hang search: only used to name the bug
// behind a panic, never to decide whether a reboot reproduced. Nil without
// -confirm_cmd, in which case a panic is still a non-repro, just an unnamed one.
func hangGate() *crashGate {
	if *flagConfirmCmd == "" {
		return nil
	}
	log.Logf(0, "Hang target: a probe that panics the box is a DIFFERENT bug, named via -confirm_cmd")
	return &crashGate{targetSig: hangGateSig, confirmCmd: strings.Fields(*flagConfirmCmd)}
}

// markHang records that the subset key hung, started at `at`: a positive for the
// search (memo true), or for a verification the confirmation (VerifiedCrash).
// Hanging is set either way so the next launch knows the device is wedged until
// the box reboots, and so the caller can tell this exit from an error.
func (s *ddState) markHang(key string, verifying bool, at float64) {
	s.Attempting, s.AttemptingAt, s.AttemptingKey = "", 0, ""
	s.Verifying, s.VerifyingAt = "", 0
	s.Hanging, s.HangingAt = key, at
	if verifying {
		s.VerifiedCrash = key
	} else {
		s.Memo[key] = true
	}
}

// hangReproduced is the -target_hang counterpart of failHang: the subset hung,
// which is the answer the search was asking for. Records it, saves its program
// as hang.syz, and exits non-zero so the caller reboots. Never returns.
func hangReproduced(state *ddState, statePath, culpritPath, key string, data []byte, verifying bool) {
	state.markHang(key, verifying, gateNow())
	saveHang(culpritPath, data)
	if err := saveDdState(statePath, state); err != nil {
		failf("checkpoint: %v", err)
	}
	mask, _ := strconv.ParseUint(key, 16, 64)
	what := "the search records it as REPRODUCING"
	if verifying {
		what = "the culprit is VERIFIED (it hangs on its own)"
	}
	failf("subset %v HUNG (no result after %ds): %s.\n"+
		"The wedged executor holds the coverage device until the box reboots. Capture the "+
		"stack (sudo fuzz-session.py diagnose-hang), REBOOT, and relaunch: the search "+
		"resumes from the checkpoint.", setBits(mask), *flagProgTimeout, what)
}

// pendingHangThisBoot is the subset whose hang still wedges the device: a
// Hanging mask that loadDdState did not clear, because the box has not rebooted
// since it was stamped. Empty when the device is free.
func (s *ddState) pendingHangThisBoot() string {
	return s.Hanging
}

// recoverHangAttempt resolves a search probe that was pending when the box went
// down, in a -target_hang search. The box rebooted mid-probe, so the subset
// panicked rather than hung: not a reproduction. It is memoized as a negative so
// the search does not walk into the same panic again, and, when the gate can
// name the bug, recorded as another bug's crash so its program is kept.
func (s *ddState) recoverHangAttempt(key string, at float64, gate *crashGate, cacheKey string) {
	s.Memo[key] = false
	sig := "unknown"
	if v, other := gate.verdict(at); v == gateOther {
		s.noteOther(key, other, at)
		sig = other
	}
	if cacheKey != "" {
		s.recovered = append(s.recovered, recoveredProbe{cacheKey: cacheKey,
			outcome: outcomeCrashPrefix + sig, at: at})
	}
	log.Logf(0, "hang target: the box went down while testing %s -- a panic, not a hang; "+
		"not counted as a repro", key)
}

// recoverHangVerify resolves a verification that was pending when the box went
// down, in a -target_hang search: the culprit panicked on its own instead of
// hanging, so verification failed (recorded once).
func (s *ddState) recoverHangVerify(key string, at float64, gate *crashGate) {
	if v, other := gate.verdict(at); v == gateOther {
		s.noteOther(key, other, at)
	}
	if !slices.Contains(s.VerifyFailed, key) {
		s.VerifyFailed = append(s.VerifyFailed, key)
	}
	log.Logf(0, "hang target: the box went down while re-checking %s -- it panicked "+
		"instead of hanging; verification failed", key)
}

// reproNoun is what a reproducing subset does, for log lines shared by both
// modes. "crash" in crash mode, so those lines read exactly as before.
func reproNoun() string {
	if *flagTargetHang {
		return "hang"
	}
	return "crash"
}
