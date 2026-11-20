// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Dead-producer pruning: the last pass over a ring-hang culprit (ringhang.go).
//
// The call-level reductions only remove method and trap calls; every producer
// stays. A culprit that came from fuzzing therefore keeps opens nobody uses: in
// a live run, 11 of the final 15 calls were syz_IOServiceOpen and only two of
// their handles were ever referenced. This pass removes, to a fixpoint, every
// call that
//
//   - is not a method or trap call (those were each shown necessary on device),
//   - produces at least one resource (an out/inout ResultArg, or its return), and
//   - whose produced resources no remaining call references.
//
// That is generic -- any producer, not only IOServiceOpen; an open$dir whose
// fd_dir only fed an openat nobody used goes with it. A producer referenced by
// anything (a close counts) stays. It is pure dead code in syzkaller's data
// flow: a kept call names its handle through the resource variable, not by
// position, so removing an earlier open does not change which connection a
// remaining call uses -- the executor fills each reference from the copyout of
// its own producer.
//
// The one way removal could change behaviour is a kept call that names a handle
// LITERALLY (a resource argument holding a plain value rather than a reference):
// the kernel's handle numbering depends on how many earlier opens ran, so a
// literal port that happened to name a removed open's connection would now name
// something else. When the program has such a literal (other than 0 and the
// resource's special values), the pass removes nothing and says why, rather than
// ship a culprit that was never verified. So the pass never needs a probe: it
// either removes pure dead code or leaves the program as verified.

package main

import (
	"fmt"
	"slices"

	"github.com/google/syzkaller/prog"
)

type pruneResult struct {
	p *prog.Prog
	// removed are the indices (in the input program) of the calls removed.
	removed []int
	// skipped says why dead producers were found but kept, or "".
	skipped string
}

func pruneDeadProducers(p *prog.Prog) pruneResult {
	q := p.Clone()
	orig := make(map[*prog.Call]int, len(q.Calls))
	for i, c := range q.Calls {
		orig[c] = i
	}
	var removed []int
	for {
		used := usedResults(q)
		victim := -1
		for i := len(q.Calls) - 1; i >= 0 && victim < 0; i-- {
			c := q.Calls[i]
			if isConnectCall(c.Meta.Name) {
				continue
			}
			prod := producedResults(c)
			if len(prod) == 0 {
				continue
			}
			dead := true
			for _, r := range prod {
				if used[r] {
					dead = false
					break
				}
			}
			if dead {
				victim = i
			}
		}
		if victim < 0 {
			break
		}
		removed = append(removed, orig[q.Calls[victim]])
		q.RemoveCall(victim)
	}
	if len(removed) == 0 {
		return pruneResult{p: p}
	}
	if lit := literalHandles(q); len(lit) > 0 {
		return pruneResult{p: p, skipped: fmt.Sprintf("%d unused producer(s) kept: %s names a "+
			"handle literally, and its value depends on how many producers ran before it",
			len(removed), lit[0])}
	}
	slices.Sort(removed)
	return pruneResult{p: q, removed: removed}
}

// producedResults are the resources c creates: its return value and every
// out/inout resource argument.
func producedResults(c *prog.Call) []*prog.ResultArg {
	var out []*prog.ResultArg
	prog.ForeachArg(c, func(arg prog.Arg, _ *prog.ArgCtx) {
		if a, ok := arg.(*prog.ResultArg); ok && a.Dir() != prog.DirIn {
			out = append(out, a)
		}
	})
	return out
}

// usedResults is every resource some call in p references.
func usedResults(p *prog.Prog) map[*prog.ResultArg]bool {
	used := map[*prog.ResultArg]bool{}
	for _, c := range p.Calls {
		prog.ForeachArg(c, func(arg prog.Arg, _ *prog.ArgCtx) {
			if a, ok := arg.(*prog.ResultArg); ok && a.Res != nil {
				used[a.Res] = true
			}
		})
	}
	return used
}

// literalHandles describes the resource arguments in p that hold a plain value
// a kernel could have handed out (not 0, not one of the type's special values).
func literalHandles(p *prog.Prog) []string {
	var out []string
	for i, c := range p.Calls {
		prog.ForeachArg(c, func(arg prog.Arg, _ *prog.ArgCtx) {
			a, ok := arg.(*prog.ResultArg)
			if !ok || a.Res != nil || a.Dir() == prog.DirOut || a.Val == 0 {
				return
			}
			if rt, ok := a.Type().(*prog.ResourceType); ok && slices.Contains(rt.SpecialValues(), a.Val) {
				return
			}
			out = append(out, fmt.Sprintf("call #%d %s (0x%x)", i, c.Meta.Name, a.Val))
		})
	}
	return out
}

// pruneItems applies pruneDeadProducers to each program of a culprit and logs
// what it did. A program left with no calls is dropped.
func pruneItems(items []seqItem) ([]seqItem, []string) {
	var out []seqItem
	var notes []string
	for _, it := range items {
		r := pruneDeadProducers(it.p)
		where := it.name
		if where == "" {
			where = "the culprit"
		}
		switch {
		case r.skipped != "":
			notes = append(notes, fmt.Sprintf("%s: %s", where, r.skipped))
		case len(r.removed) > 0:
			notes = append(notes, fmt.Sprintf("%s: removed %d unused producer(s), calls %v; %d calls left",
				where, len(r.removed), r.removed, len(r.p.Calls)))
		}
		if len(r.p.Calls) == 0 {
			continue
		}
		it.p = r.p
		out = append(out, it)
	}
	return out, notes
}
