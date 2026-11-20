// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/syzkaller/prog"
)

func testCache(t *testing.T, job string) *probeCache {
	t.Helper()
	withTargetHang(t)
	old := *flagResultCache
	t.Cleanup(func() { *flagResultCache = old })
	*flagResultCache = filepath.Join(t.TempDir(), "cache.json")
	c := activeCache()
	c.job = job
	return c
}

// Positives come back to any job; a clean result is recorded but never handed
// out, and never overwrites a positive (it marks it as seen clean once).
func TestCachePositiveRulesAndCleanNotReused(t *testing.T) {
	c := testCache(t, "t1")
	hung := 2
	c.record("h", cacheEntry{Outcome: outcomeHang, HungIndex: &hung})
	c.record("p", cacheEntry{Outcome: outcomeCrashPrefix + "abcd"})
	c.record("c", cacheEntry{Outcome: outcomeClean})
	other := &probeCache{path: c.path, job: "t2"}
	if e := other.positive("h"); e == nil || e.Outcome != outcomeHang || *e.HungIndex != 2 || e.Job != "t1" {
		t.Errorf("hang not reused across jobs: %+v", e)
	}
	if e := other.positive("p"); e == nil || crashSig(e.Outcome) != "abcd" {
		t.Errorf("crash not reused across jobs: %+v", e)
	}
	if e := other.positive("c"); e != nil {
		t.Errorf("a clean result was handed out: %+v", e)
	}
	if d := readCacheData(c.path); d.Probes["c"] == nil || d.Probes["c"].Outcome != outcomeClean {
		t.Errorf("clean result not recorded for stats: %+v", d.Probes["c"])
	}
	other.record("h", cacheEntry{Outcome: outcomeClean})
	if e := other.positive("h"); e == nil || e.CleanSeen != 1 {
		t.Errorf("a clean observation replaced a hang: %+v", e)
	}
	other.record("c", cacheEntry{Outcome: outcomeHang})
	if e := other.positive("c"); e == nil {
		t.Error("a hang did not replace a clean result")
	}
}

// Only hang searches use the cache, and an absent cache is a no-op everywhere.
func TestCacheOnlyForHangSearches(t *testing.T) {
	old := *flagResultCache
	t.Cleanup(func() { *flagResultCache = old })
	*flagResultCache = filepath.Join(t.TempDir(), "cache.json")
	if activeCache() != nil {
		t.Error("a crash search got a result cache")
	}
	var c *probeCache
	c.record("k", cacheEntry{Outcome: outcomeHang})
	if c.positive("k") != nil {
		t.Error("nil cache answered")
	}
	if _, err := os.Stat(*flagResultCache); err == nil {
		t.Error("nil cache wrote a file")
	}
}

// A known culprit matches a ring holding its slot programs in order (other
// slots between them are fine), or a ring slot that is the culprit itself; a
// culprit whose program file is gone is skipped.
func TestMatchKnownCulprit(t *testing.T) {
	dir := t.TempDir()
	prog := filepath.Join(dir, "culprit.syz")
	if err := os.WriteFile(prog, []byte("x\n"), 0644); err != nil {
		t.Fatal(err)
	}
	known := []knownCulprit{
		{ID: "gone", SlotHashes: []string{"a"}, Program: filepath.Join(dir, "missing.syz")},
		{ID: "seq", SlotHashes: []string{"a", "c"}, Program: prog},
		{ID: "merged", MergedHash: "m", Program: prog},
	}
	if k := matchKnownCulprit(known, []string{"a", "b", "c"}); k == nil || k.ID != "seq" {
		t.Errorf("subsequence: %+v", k)
	}
	if k := matchKnownCulprit(known, []string{"c", "a"}); k != nil {
		t.Errorf("out of order matched: %+v", k)
	}
	if k := matchKnownCulprit(known, []string{"x", "m"}); k == nil || k.ID != "merged" {
		t.Errorf("merged hash: %+v", k)
	}
}

// A multi-slot file splits back into its programs, and also reads as one
// program (the concatenation) for naming syscalls.
func TestMultiSlotRoundTrip(t *testing.T) {
	tgt, err := prog.GetTarget("darwin", "amd64")
	if err != nil {
		t.Skipf("darwin target unavailable: %v", err)
	}
	var items []seqItem
	for i, sel := range []string{selA, selH} {
		p, err := tgt.Deserialize([]byte(slotProg(sel, 1)), prog.NonStrict)
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, seqItem{unit: i, name: "id=" + sel, p: p})
	}
	data := renderItems(items)
	back, err := parseMultiSlot(tgt, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(back) != 2 || back[0].name != "id="+selA || !strings.Contains(string(back[1].p.Serialize()), selH) {
		t.Errorf("round trip = %+v", back)
	}
	whole, err := tgt.Deserialize(data, prog.NonStrict)
	if err != nil || len(whole.Calls) != 6 {
		t.Errorf("as one program: %v calls, err %v", len(whole.Calls), err)
	}
	if one := renderItems(items[:1]); strings.Contains(string(one), multiSlotMarker) {
		t.Error("a one-program probe was written as multi-slot")
	}
	if got, _ := parseMultiSlot(tgt, renderItems(items[:1])); len(got) != 1 {
		t.Errorf("a plain program parsed as %d sections", len(got))
	}
	if probeKey([]*prog.Prog{items[0].p}) == probeKey([]*prog.Prog{items[0].p, items[1].p}) {
		t.Error("probe keys collide")
	}
}
