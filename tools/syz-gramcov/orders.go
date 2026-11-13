// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Call-ordering evidence mined from the run itself.
//
// Some calls fail until another call has succeeded on the same connection (a
// state guard: kIOReturnNotOpen until "open", kIOReturnNoDevice until "create").
// The grammar cannot see that, but the run can: for every executed call B, note
// which calls A had already succeeded on B's connection, and compare B's results
// with and without each A. An A whose presence turns B's usual error into
// success, or into a different error, is a setter B depends on.
//
// Connections are identified by the resource B's first argument refers to,
// followed back through calls that return their connection
// (syz_IOConnectCallMethodConn), so a sub-typed connection counts as its root.

package main

import (
	"sort"
	"strings"

	"github.com/google/syzkaller/prog"
)

type pairStats struct {
	n, ok int
	errs  map[int32]int
}

func (p *pairStats) add(code int32) {
	p.n++
	if code == 0 {
		p.ok++
	}
	if p.errs == nil {
		p.errs = make(map[int32]int)
	}
	p.errs[code]++
}

type orderStats struct {
	all   map[string]*pairStats            // B -> results of B
	after map[string]map[string]*pairStats // B -> A -> results of B with A succeeded before
}

func newOrderStats() *orderStats {
	return &orderStats{all: make(map[string]*pairStats), after: make(map[string]map[string]*pairStats)}
}

// connRoot maps every result arg a program produces to the root connection it
// stands for.
func connRoots(p *prog.Prog) map[*prog.ResultArg]*prog.ResultArg {
	producer := make(map[*prog.ResultArg]*prog.Call)
	for _, c := range p.Calls {
		if c.Ret != nil {
			producer[c.Ret] = c
		}
		prog.ForeachArg(c, func(arg prog.Arg, _ *prog.ArgCtx) {
			if r, ok := arg.(*prog.ResultArg); ok && r.Dir() != prog.DirIn {
				producer[r] = c
			}
		})
	}
	var root func(r *prog.ResultArg, depth int) *prog.ResultArg
	root = func(r *prog.ResultArg, depth int) *prog.ResultArg {
		c := producer[r]
		if c == nil || depth > 8 || r != c.Ret || len(c.Args) == 0 {
			return r
		}
		// A call that returns its first argument's connection.
		if a, ok := c.Args[0].(*prog.ResultArg); ok && a.Res != nil {
			return root(a.Res, depth+1)
		}
		return r
	}
	res := make(map[*prog.ResultArg]*prog.ResultArg)
	for r := range producer {
		res[r] = root(r, 0)
	}
	return res
}

func firstConn(c *prog.Call, roots map[*prog.ResultArg]*prog.ResultArg) *prog.ResultArg {
	if len(c.Args) == 0 {
		return nil
	}
	a, ok := c.Args[0].(*prog.ResultArg)
	if !ok || a.Res == nil {
		return nil
	}
	if r := roots[a.Res]; r != nil {
		return r
	}
	return a.Res
}

// record accounts one executed program; codes[i] is call i's result, executed[i]
// whether it ran.
func (o *orderStats) record(p *prog.Prog, codes []int32, executed []bool) {
	roots := connRoots(p)
	succeeded := make(map[*prog.ResultArg]map[string]bool) // connection -> calls that succeeded on it
	for i, c := range p.Calls {
		if i >= len(codes) || !executed[i] {
			continue
		}
		conn := firstConn(c, roots)
		if conn == nil {
			continue
		}
		name := c.Meta.Name
		// A call on a connection that never opened (or was closed) says nothing
		// about state on a live one; counting it would credit every earlier
		// success -- which implies the open worked -- as a setter.
		if codes[i] == machSendInvalidDest {
			continue
		}
		st := o.all[name]
		if st == nil {
			st = &pairStats{}
			o.all[name] = st
		}
		st.add(codes[i])
		for a := range succeeded[conn] {
			if a == name {
				continue
			}
			m := o.after[name]
			if m == nil {
				m = make(map[string]*pairStats)
				o.after[name] = m
			}
			ps := m[a]
			if ps == nil {
				ps = &pairStats{}
				m[a] = ps
			}
			ps.add(codes[i])
		}
		if codes[i] == 0 {
			if succeeded[conn] == nil {
				succeeded[conn] = make(map[string]bool)
			}
			succeeded[conn][name] = true
		}
	}
}

// OrderEdge says consumer's results change when setter succeeded on the same
// connection first.
type OrderEdge struct {
	Setter   string  `json:"setter"`
	Consumer string  `json:"consumer"`
	Alone    string  `json:"alone"` // consumer's top result code without the setter
	After    string  `json:"after"` // and with it ("0x0": success dominates)
	OKAlone  float64 `json:"ok_alone"`
	OKAfter  float64 `json:"ok_after"`
	N        int     `json:"n"` // executions of consumer after setter
}

// MACH_SEND_INVALID_DEST: the connection is gone.
const machSendInvalidDest = 0x10000003

const (
	orderMinN     = 20  // executions on each side before judging
	orderOKGain   = 0.2 // success share gained with the setter
	orderTopShare = 0.5 // the usual error must dominate without the setter...
	orderTopDrop  = 0.5 // ...and fall below this fraction of that share with it
)

func top(errs map[int32]int, n int) (int32, float64) {
	var best int32
	cnt := -1
	for c, k := range errs {
		if k > cnt || k == cnt && c < best {
			best, cnt = c, k
		}
	}
	if n == 0 {
		return 0, 0
	}
	return best, float64(cnt) / float64(n)
}

func (o *orderStats) edges() []OrderEdge {
	var res []OrderEdge
	for b, m := range o.after {
		all := o.all[b]
		for a, with := range m {
			// Setters are method calls on the connection; closing it or anything
			// else that leaves it dead is not state a consumer needs.
			if !strings.HasPrefix(a, "syz_IOConnectCall") {
				continue
			}
			// without = all - with
			wo := &pairStats{n: all.n - with.n, ok: all.ok - with.ok, errs: make(map[int32]int)}
			for c, k := range all.errs {
				wo.errs[c] = k - with.errs[c]
			}
			if with.n < orderMinN || wo.n < orderMinN {
				continue
			}
			okW, okWo := float64(with.ok)/float64(with.n), float64(wo.ok)/float64(wo.n)
			e, share := top(wo.errs, wo.n)
			shareW := float64(with.errs[e]) / float64(with.n)
			gained := okW-okWo >= orderOKGain
			moved := e != 0 && share >= orderTopShare && shareW < orderTopDrop*share
			if !gained && !moved {
				continue
			}
			after, _ := top(with.errs, with.n)
			if after == machSendInvalidDest {
				continue
			}
			res = append(res, OrderEdge{
				Setter: a, Consumer: b, Alone: codeHex(e), After: codeHex(after),
				OKAlone: okWo, OKAfter: okW, N: with.n,
			})
		}
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Consumer != res[j].Consumer {
			return res[i].Consumer < res[j].Consumer
		}
		return res[i].Setter < res[j].Setter
	})
	return res
}
