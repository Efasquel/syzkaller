// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Function-level coverage against the Boot Kernel Collection.
//
// A PC count says how much was covered; this says where the rest is. With the
// BKC in kernel_obj, pkg/cover's Mach-O backend enumerates every instrumented
// basic block of every kext, so each function of the fuzzed kext can be listed
// as covered, partly covered or never entered -- and a big function that is
// never entered is usually an external method the descriptions get wrong or
// do not describe at all.
//
// This is optional. It needs a BKC instrumented by Pishi (the backend finds
// basic blocks by their branches into the Pishi trampolines), so with KextFuzz
// or without kernel_obj the run reports PCs and per-call results only.

package main

import (
	"fmt"
	"sort"

	"github.com/google/syzkaller/pkg/cover/backend"
	"github.com/google/syzkaller/pkg/mgrconfig"
)

type FuncReport struct {
	// Units are the kexts (fileset entries) at least one covered PC fell in.
	Units []UnitReport `json:"units"`
	// Unmapped counts covered PCs that fell in no kext. A large number means
	// the device reports addresses the BKC does not use (e.g. slid ones).
	Unmapped int `json:"unmapped"`
}

type UnitReport struct {
	Name    string `json:"name"`
	PCs     int    `json:"pcs"`
	Covered int    `json:"covered"`
	// Functions lists every function with basic blocks, partly covered ones
	// first, then the never-entered ones by size.
	Functions []FuncCover `json:"functions"`
}

type FuncCover struct {
	Name    string   `json:"name"`
	PCs     int      `json:"pcs"`
	Covered int      `json:"covered"`
	Calls   []string `json:"calls,omitempty"` // calls that reached it, at most maxFuncCalls
}

const maxFuncCalls = 5

type funcIndex struct {
	impl *backend.Impl
}

func loadFuncIndex(cfg *mgrconfig.Config) (*funcIndex, error) {
	if cfg.KernelObj == "" {
		return nil, fmt.Errorf("kernel_obj is not set")
	}
	modules, err := backend.DiscoverModules(cfg.SysTarget, cfg.KernelObj, cfg.KernelObjFile, cfg.ModuleObj)
	if err != nil {
		return nil, err
	}
	impl, err := backend.Make(cfg, modules)
	if err != nil {
		return nil, err
	}
	return &funcIndex{impl: impl}, nil
}

// report maps the covered PCs onto functions. callPCs gives, per call name,
// the PCs it covered, to name the calls that reach each function.
func (fi *funcIndex) report(covered []uint64, callPCs map[string]map[uint64]bool) *FuncReport {
	cov := make(map[uint64]bool, len(covered))
	for _, pc := range covered {
		cov[pc] = true
	}
	rep := &FuncReport{}
	mapped := 0
	for _, unit := range fi.impl.Units {
		ur := UnitReport{Name: unit.Name, PCs: len(unit.PCs)}
		for _, pc := range unit.PCs {
			if cov[pc] {
				ur.Covered++
			}
		}
		if ur.Covered == 0 {
			continue
		}
		mapped += ur.Covered
		for _, sym := range fi.impl.Symbols {
			if sym.Unit != unit || len(sym.PCs) == 0 {
				continue
			}
			fc := FuncCover{Name: sym.Name, PCs: len(sym.PCs)}
			callers := make(map[string]bool)
			for _, pc := range sym.PCs {
				if !cov[pc] {
					continue
				}
				fc.Covered++
				if len(callers) >= maxFuncCalls {
					continue
				}
				for call, pcs := range callPCs {
					if pcs[pc] {
						callers[call] = true
					}
				}
			}
			for call := range callers {
				fc.Calls = append(fc.Calls, call)
			}
			sort.Strings(fc.Calls)
			if len(fc.Calls) > maxFuncCalls {
				fc.Calls = fc.Calls[:maxFuncCalls]
			}
			ur.Functions = append(ur.Functions, fc)
		}
		sortFuncs(ur.Functions)
		rep.Units = append(rep.Units, ur)
	}
	rep.Unmapped = len(cov) - mapped
	sort.Slice(rep.Units, func(i, j int) bool { return rep.Units[i].Covered > rep.Units[j].Covered })
	return rep
}

// sortFuncs orders functions by what an agent should look at: partly covered
// first (most uncovered blocks first), then never entered (largest first),
// then fully covered.
func sortFuncs(funcs []FuncCover) {
	rank := func(f FuncCover) int {
		switch {
		case f.Covered > 0 && f.Covered < f.PCs:
			return 0
		case f.Covered == 0:
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(funcs, func(i, j int) bool {
		a, b := funcs[i], funcs[j]
		if rank(a) != rank(b) {
			return rank(a) < rank(b)
		}
		if ua, ub := a.PCs-a.Covered, b.PCs-b.Covered; ua != ub {
			return ua > ub
		}
		return a.Name < b.Name
	})
}
