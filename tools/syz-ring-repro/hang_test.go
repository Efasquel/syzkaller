// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// withTargetHang runs the test body with -target_hang set, restoring it after.
func withTargetHang(t *testing.T) {
	t.Helper()
	old := *flagTargetHang
	*flagTargetHang = true
	t.Cleanup(func() { *flagTargetHang = old })
}

// A hang-target checkpoint says so, and keeps saying so across a round trip;
// the positive it recorded is memoized, not left for the search to retry.
func TestHangTargetCheckpointRoundTrips(t *testing.T) {
	withTargetHang(t)
	path := filepath.Join(t.TempDir(), "call_state.json")
	s := loadDdState(path, 4, "p", kindCall)
	if !s.TargetHang {
		t.Fatal("a fresh checkpoint under -target_hang is not marked TargetHang")
	}
	s.markHang("5", false, 1) // hung on a boot long gone
	if err := saveDdState(path, s); err != nil {
		t.Fatal(err)
	}
	got := loadDdState(path, 4, "p", kindCall)
	if !got.TargetHang {
		t.Error("TargetHang did not survive the round trip")
	}
	if !got.Memo["5"] {
		t.Errorf("the hung subset is not memoized as reproducing: %v", got.Memo)
	}
	if got.Hanging != "" {
		t.Errorf("Hanging = %q after a reboot, want cleared", got.Hanging)
	}
}

// A crash-mode checkpoint must be what it always was: no target_hang field on
// disk, and a pending probe found after a reboot is still a crash.
func TestCrashModeCheckpointIsUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "conn_state.json")
	s := loadDdState(path, 4, "p", kindConnection)
	s.Attempting = "3"
	if err := saveDdState(path, s); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "target_hang") {
		t.Errorf("crash-mode checkpoint mentions target_hang:\n%s", data)
	}
	if got := loadDdState(path, 4, "p", kindConnection); !got.Memo["3"] {
		t.Errorf("crash mode: a reboot mid-probe is no longer a crash: %v", got.Memo)
	}
}

// The two modes' memos answer different questions, so neither is reused by the
// other: a crash checkpoint loaded for a hang search starts fresh, and back.
func TestCheckpointIsNotReusedAcrossModes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "conn_state.json")
	crash := &ddState{Kind: kindConnection, NUnits: 4, ProgHash: "p", Memo: map[string]bool{"3": true}}
	if err := saveDdState(path, crash); err != nil {
		t.Fatal(err)
	}
	func() {
		withTargetHang(t)
		got := loadDdState(path, 4, "p", kindConnection)
		if len(got.Memo) != 0 || !got.TargetHang {
			t.Errorf("hang search reused a crash memo: %+v", got)
		}
		got.Memo["5"] = true
		if err := saveDdState(path, got); err != nil {
			t.Fatal(err)
		}
		*flagTargetHang = false
	}()
	if got := loadDdState(path, 4, "p", kindConnection); len(got.Memo) != 0 || got.TargetHang {
		t.Errorf("crash search reused a hang memo: %+v", got)
	}
}

// The search driven the way minimize drives it under -target_hang: a probe that
// hangs memoizes its mask as positive and the process exits for a reboot; the
// next launch replays the memo and goes on. It must converge to the culprit,
// spend exactly one reboot finding it (enumeration's only positive is the
// answer), and never run a decided mask again -- in particular not the one that
// hung, which crash mode would have retried.
func TestHangTargetSearchReplay(t *testing.T) {
	withTargetHang(t)
	const n = 6
	const maxK = 3
	const culprit = uint64(0b000100) // call 2 alone wedges the driver
	path := filepath.Join(t.TempDir(), "call_state.json")

	type reboot struct{}
	var result uint64
	reboots, deviceProbes := 0, 0
	for boots := 1; ; boots++ {
		if boots > 10 {
			t.Fatalf("did not converge after %d boots", boots)
		}
		d := loadDdState(path, n, "p", kindCall)
		if d.pendingHangThisBoot() != "" {
			t.Fatalf("boot %d: a hang from a previous boot still reads as pending", boots)
		}
		rebooted := false
		func() {
			defer func() {
				if r := recover(); r != nil {
					if _, ok := r.(reboot); !ok {
						panic(r)
					}
					rebooted = true
					reboots++
				}
			}()
			result = searchCulprit(n, maxK, func(mask uint64) bool {
				key := maskKey(mask)
				if v, ok := d.Memo[key]; ok {
					return v
				}
				deviceProbes++
				if mask&culprit == culprit {
					d.markHang(key, false, 1) // what hangReproduced records
					if err := saveDdState(path, d); err != nil {
						t.Fatal(err)
					}
					panic(reboot{}) // exit non-zero; the caller reboots
				}
				d.Memo[key] = false
				if err := saveDdState(path, d); err != nil {
					t.Fatal(err)
				}
				return false
			})
		}()
		if !rebooted {
			break
		}
	}
	if result != culprit {
		t.Fatalf("converged to 0x%x, want 0x%x", result, culprit)
	}
	if reboots != 1 {
		t.Errorf("%d reboots to find the culprit, want 1", reboots)
	}
	if want := searchProbeCount(t, n, maxK, culprit); deviceProbes != want {
		t.Errorf("%d device probes, want %d: a decided mask was probed again", deviceProbes, want)
	}
}

// Verification under -target_hang: the culprit hanging on its own is the
// confirmation, read back on the next launch as VerifiedCrash.
func TestHangTargetVerifyHangConfirms(t *testing.T) {
	withTargetHang(t)
	path := filepath.Join(t.TempDir(), "call_state.json")
	s := loadDdState(path, 4, "p", kindCall)
	s.Memo["4"] = true
	s.Verifying, s.VerifyingAt = "4", 1
	s.markHang("4", true, 1)
	if err := saveDdState(path, s); err != nil {
		t.Fatal(err)
	}
	got := loadDdState(path, 4, "p", kindCall)
	if got.VerifiedCrash != "4" {
		t.Errorf("VerifiedCrash = %q, want 4", got.VerifiedCrash)
	}
	if got.Verifying != "" || got.Hanging != "" {
		t.Errorf("left pending: verifying=%q hanging=%q", got.Verifying, got.Hanging)
	}
	if m, verified, ok := got.bestCulprit(); !ok || !verified || m != 4 {
		t.Errorf("bestCulprit = 0x%x verified=%v ok=%v, want 0x4 true true", m, verified, ok)
	}
}

// A hang from THIS boot is still pending at the next launch (the device is
// wedged), so minimize refuses to probe instead of reading every timeout as a
// positive.
func TestHangTargetHangThisBootStaysPending(t *testing.T) {
	withTargetHang(t)
	path := filepath.Join(t.TempDir(), "call_state.json")
	s := loadDdState(path, 4, "p", kindCall)
	s.markHang("2", false, gateNow()+3600) // stamped after this boot began
	if err := saveDdState(path, s); err != nil {
		t.Fatal(err)
	}
	if bootEpoch() == 0 {
		t.Skip("boot time unknown here; rebootedSince is permissive")
	}
	if got := loadDdState(path, 4, "p", kindCall); got.pendingHangThisBoot() != "2" {
		t.Errorf("pending hang = %q, want 2", got.pendingHangThisBoot())
	}
}

// A probe that panics the box is a different bug in a hang search: memoized as
// a NON-repro (the opposite of crash mode), and when the gate can name the bug,
// recorded so its program is saved.
func TestHangTargetPanicIsAnotherBug(t *testing.T) {
	withTargetHang(t)
	s := &ddState{Memo: map[string]bool{}, TargetHang: true}
	s.recoverAttempt("3", 1000.0, 4, echoGate("other"))
	if v, ok := s.Memo["3"]; !ok || v {
		t.Errorf("Memo[3] = %v (present=%v), want false", v, ok)
	}
	if len(s.OtherCrashes) != 1 || s.OtherCrashes[0].Mask != "3" {
		t.Errorf("other bug not recorded: %+v", s.OtherCrashes)
	}
	// Ungated, or a panic nobody could fingerprint: still not a hang.
	for _, gate := range []*crashGate{nil, echoGate("none")} {
		s := &ddState{Memo: map[string]bool{}, TargetHang: true}
		s.recoverAttempt("3", 1000.0, 4, gate)
		if v, ok := s.Memo["3"]; !ok || v {
			t.Errorf("gate %v: Memo[3] = %v (present=%v), want false", gate, v, ok)
		}
		if len(s.OtherCrashes) != 0 {
			t.Errorf("gate %v: an unnamed panic was filed as another bug", gate)
		}
	}
}

// A culprit that panics on its own instead of hanging fails verification.
func TestHangTargetPanicDuringVerifyFails(t *testing.T) {
	withTargetHang(t)
	s := &ddState{Memo: map[string]bool{"2": true}, TargetHang: true}
	s.recoverVerify("2", 1000.0, 4, nil)
	if s.VerifiedCrash != "" {
		t.Errorf("a panic verified a hang culprit: %q", s.VerifiedCrash)
	}
	if !slices.Contains(s.VerifyFailed, "2") {
		t.Errorf("VerifyFailed = %v, want [2]", s.VerifyFailed)
	}
	// Recorded once: the same reboot read again does not grow the list.
	s.recoverVerify("2", 1000.0, 4, nil)
	if len(s.VerifyFailed) != 1 {
		t.Errorf("VerifyFailed = %v, want one entry", s.VerifyFailed)
	}
}

// The hang gate never matches a panic: whatever the confirm command reads is
// another bug, and its name comes back for the record.
func TestHangGateNamesThePanic(t *testing.T) {
	withTargetHang(t)
	old := *flagConfirmCmd
	*flagConfirmCmd = "/bin/echo other"
	t.Cleanup(func() { *flagConfirmCmd = old })
	g := newGate()
	if g == nil || g.targetSig != hangGateSig {
		t.Fatalf("newGate under -target_hang = %+v", g)
	}
	if v, sig := g.verdict(1000); v != gateOther || sig != hangGateSig {
		// /bin/echo echoes the appended target back as the "other" signature.
		t.Errorf("verdict = %v %q", v, sig)
	}
}
