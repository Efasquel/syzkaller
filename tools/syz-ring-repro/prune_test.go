// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/syzkaller/prog"
)

func darwinTarget(t *testing.T) *prog.Target {
	t.Helper()
	tgt, err := prog.GetTarget("darwin", "amd64")
	if err != nil {
		t.Skipf("darwin target unavailable: %v", err)
	}
	return tgt
}

func method(port, sel string) string {
	return fmt.Sprintf("syz_IOConnectCallMethod(%s, %s, &AUTO, 0x0, &AUTO, 0x0, &AUTO, &AUTO, &AUTO, &AUTO)\n",
		port, sel)
}

// t2's verified culprit, in shape: eleven opens r0..r10, of which only r0 and
// r2 are used, then sel0(r0), sel36(r2), sel60(r0), sel2(r0). (In t2, sel60
// also takes r1/r3 from sel0's OUTPUT; the generic darwin grammar here has no
// method that produces resources, and either way sel0 is a method call -- shown
// necessary on device -- and is never pruned, so those outputs stay produced.)
// The pass keeps the two used opens and the four methods, in order, each method
// still bound to the same open it used before.
func TestPruneT2ShapedCulprit(t *testing.T) {
	tgt := darwinTarget(t)
	var src strings.Builder
	for i := 0; i <= 10; i++ {
		fmt.Fprintf(&src, "syz_IOServiceOpen(&AUTO='AppleSSE\\x00', 0x%x, &AUTO=<r%d=>0x0)\n", i, i)
	}
	src.WriteString(method("r0", "0x0") + method("r2", "0x24") + method("r0", "0x3c") + method("r0", "0x2"))
	p, err := tgt.Deserialize([]byte(src.String()), prog.NonStrict)
	if err != nil {
		t.Fatal(err)
	}
	r := pruneDeadProducers(p)
	if r.skipped != "" {
		t.Fatalf("skipped: %s", r.skipped)
	}
	if want := []int{1, 3, 4, 5, 6, 7, 8, 9, 10}; !equalInts(r.removed, want) {
		t.Errorf("removed %v, want %v", r.removed, want)
	}
	if len(r.p.Calls) != 6 || len(p.Calls) != 15 {
		t.Fatalf("%d calls left (input now %d), want 6 of 15", len(r.p.Calls), len(p.Calls))
	}
	// The opens kept are the ones whose typ arg was 0 and 2, i.e. r0 and r2.
	opens := []*prog.Call{r.p.Calls[0], r.p.Calls[1]}
	for i, want := range []uint64{0, 2} {
		if v := opens[i].Args[1].(*prog.ConstArg).Val; v != want {
			t.Errorf("kept open %d was open #%d, want #%d", i, v, want)
		}
	}
	// Each method still references the same open.
	portOf := func(c *prog.Call) *prog.ResultArg { return c.Args[0].(*prog.ResultArg).Res }
	openOut := func(c *prog.Call) *prog.ResultArg { return openProducer(c) }
	for i, want := range []int{0, 1, 0, 0} {
		if portOf(r.p.Calls[2+i]) != openOut(opens[want]) {
			t.Errorf("method %d lost its connection", i)
		}
	}
	text := string(r.p.Serialize())
	for _, sel := range []string{"0x0,", "0x24,", "0x3c,", "0x2,"} {
		if !strings.Contains(text, sel) {
			t.Errorf("selector %s missing:\n%s", sel, text)
		}
	}
	if _, err := tgt.Deserialize(r.p.Serialize(), prog.NonStrict); err != nil {
		t.Errorf("pruned program does not round-trip: %v", err)
	}
	// Idempotent: nothing more to remove.
	if again := pruneDeadProducers(r.p); len(again.removed) != 0 {
		t.Errorf("second pass removed %v", again.removed)
	}
}

// Generic and transitive: any producer goes once nothing uses what it made; a
// producer referenced by any kept call (a close too) stays.
func TestPruneIsGenericAndTransitive(t *testing.T) {
	tgt := darwinTarget(t)
	src := `r0 = open$dir(&AUTO='./file0\x00', 0x0, 0x0)
r1 = openat(r0, &AUTO='./file1\x00', 0x0, 0x0)
syz_IOServiceOpen(&AUTO='AppleSSE\x00', 0x0, &AUTO=<r2=>0x0)
syz_IOServiceOpen(&AUTO='AppleSSE\x00', 0x1, &AUTO=<r3=>0x0)
` + method("r2", "0x7") + `syz_IOServiceClose(r3)
`
	p, err := tgt.Deserialize([]byte(src), prog.NonStrict)
	if err != nil {
		t.Fatal(err)
	}
	r := pruneDeadProducers(p)
	if want := []int{0, 1}; !equalInts(r.removed, want) {
		t.Errorf("removed %v, want %v (openat, then the open$dir only it used)", r.removed, want)
	}
	if len(r.p.Calls) != 4 {
		t.Errorf("%d calls left, want 4:\n%s", len(r.p.Calls), r.p.Serialize())
	}
}

// A kept call naming a handle literally might have named a removed open's
// connection; the pass then removes nothing rather than change the program.
func TestPruneKeepsEverythingWhenAHandleIsLiteral(t *testing.T) {
	tgt := darwinTarget(t)
	src := `syz_IOServiceOpen(&AUTO='AppleSSE\x00', 0x0, &AUTO=<r0=>0x0)
syz_IOServiceOpen(&AUTO='AppleSSE\x00', 0x1, &AUTO=<r1=>0x0)
` + method("r0", "0x1") + method("0x1503", "0x2")
	p, err := tgt.Deserialize([]byte(src), prog.NonStrict)
	if err != nil {
		t.Fatal(err)
	}
	r := pruneDeadProducers(p)
	if len(r.removed) != 0 || r.p != p || !strings.Contains(r.skipped, "0x1503") {
		t.Errorf("removed %v, skipped %q", r.removed, r.skipped)
	}
	// A literal 0 is the "no handle" value, not a kernel-assigned one.
	p0, _ := tgt.Deserialize([]byte(strings.Replace(src, "0x1503", "0x0", 1)), prog.NonStrict)
	if r := pruneDeadProducers(p0); len(r.removed) != 1 {
		t.Errorf("a literal 0 blocked pruning: %+v", r)
	}
}

// An open that calls a method may be benched; a plain open may not.
func TestIsBenchCall(t *testing.T) {
	for name, want := range map[string]bool{
		"syz_IOServiceOpenCall$Foo_0_via_Bar_Foo": true,
		"syz_IOConnectCallMethod$Foo_1":           true,
		"syz_IOConnectSetCFProperties$Foo":        true,
		"syz_IOServiceOpen$Bar_Foo":               false,
		"syz_IOServiceClose":                      false,
	} {
		if got := isBenchCall(name); got != want {
			t.Errorf("isBenchCall(%q) = %v, want %v", name, got, want)
		}
	}
	if isConnectCall("syz_IOServiceOpenCall$Foo_0_via_Bar_Foo") {
		t.Errorf("an OpenCall must stay an open for the reductions")
	}
}

// The benched call is the culprit's last method/trap call, across the slots of
// a multi-slot culprit; async calls and trailing closes are reported.
func TestBenchCallIsTheLastMethod(t *testing.T) {
	tgt := darwinTarget(t)
	parse := func(src string) *prog.Prog {
		p, err := tgt.Deserialize([]byte(src), prog.NonStrict)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	open := "syz_IOServiceOpen(&AUTO='AppleSSE\\x00', 0x0, &AUTO=<r0=>0x0)\n"
	first := parse(open + strings.TrimSuffix(method("r0", "0x1"), "\n") + " (async)\n")
	last := parse(open + method("r0", "0x2") + "syz_IOConnectTrap0(r0, 0x3)\nsyz_IOServiceClose(r0)\n")
	name, async, after := benchCall([]seqItem{{p: first}, {p: last}})
	if name != "syz_IOConnectTrap0" {
		t.Errorf("bench %q, want the trap (the last connect call)", name)
	}
	if len(async) != 1 || !strings.Contains(async[0], "syz_IOConnectCallMethod") {
		t.Errorf("async = %v", async)
	}
	if strings.Join(after, ",") != "syz_IOServiceClose" {
		t.Errorf("after = %v", after)
	}
}

// A ring culprit with an unused open is written pruned, the verified program
// kept beside it.
func TestRingCulpritIsPruned(t *testing.T) {
	w := newRingWorld(t, 1)
	extra := "syz_IOServiceOpen(&AUTO='AppleSSE\\x00', 0x9, &AUTO=<r5=>0x0)\n"
	slot := filepath.Join(w.ring, "slot_0002.syz")
	data, _ := os.ReadFile(slot)
	if err := os.WriteFile(slot, []byte(strings.Replace(string(data), "\n", "\n"+extra, 1)), 0644); err != nil {
		t.Fatal(err)
	}
	w.hangs = hangsAfterA
	st := w.run()
	if st.Result != ringVerified || st.Unpruned == "" {
		t.Fatalf("result %q unpruned %q", st.Result, st.Unpruned)
	}
	got, _ := os.ReadFile(st.Culprit)
	full, _ := os.ReadFile(st.Unpruned)
	if strings.Contains(string(got), "0x9,") || !strings.Contains(string(full), "0x9,") {
		t.Errorf("culprit:\n%s\nunpruned:\n%s", got, full)
	}
}
