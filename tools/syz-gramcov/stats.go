// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Per-call accounting for one evaluation run, and the report it produces.
//
// The report is written for an agent that edits descriptions, so it answers the
// questions an edit can change: does a call run at all, what does the kernel
// answer it with, and which coverage would be lost without it. A call whose
// every execution comes back kIOReturnBadArgument is a description bug (a wrong
// struct size, scalar count or selector), not a fuzzing outcome.

package main

import (
	"sort"
	"sync"
	"time"

	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/prog"
)

// extraCall names coverage from the executor's background threads, which
// belongs to no single call.
const extraCall = "<extra>"

type Stats struct {
	mu       sync.Mutex
	start    time.Time
	execs    int
	failed   int // executions that returned no info (crashed, hanged, exec failure)
	pcs      map[uint64]bool
	calls    map[string]*callStats
	curve    []CurvePoint
	lastCurv int
	orders   *orderStats
}

type callStats struct {
	name     string
	execs    int // times the call appeared in a program that ran
	executed int // of those, times the executor actually ran it
	finished int
	blocked  int
	errors   map[int32]int // result code -> count, only for executed calls
	pcs      map[uint64]bool
}

// CurvePoint is cumulative coverage after a number of executions. A curve
// still climbing at the end of the budget says the budget, not the grammar, is
// the limit.
type CurvePoint struct {
	Execs   int     `json:"execs"`
	Seconds float64 `json:"seconds"`
	PCs     int     `json:"pcs"`
}

const curveStep = 100

func NewStats() *Stats {
	return &Stats{
		start: time.Now(),
		pcs:   make(map[uint64]bool),
		calls:  make(map[string]*callStats),
		orders: newOrderStats(),
	}
}

// Seed registers the enabled calls up front, so a call the fuzzer never
// generated shows up in the report with zero executions instead of not at all.
func (s *Stats) Seed(names []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, name := range names {
		s.call(name)
	}
}

func (s *Stats) call(name string) *callStats {
	cs := s.calls[name]
	if cs == nil {
		cs = &callStats{
			name:   name,
			errors: make(map[int32]int),
			pcs:    make(map[uint64]bool),
		}
		s.calls[name] = cs
	}
	return cs
}

// Record accounts one finished request and returns the PCs it covered for the
// first time. names are the program's call names in order, matching
// res.Info.Calls.
func (s *Stats) Record(names []string, res *queue.Result) []uint64 {
	return s.RecordProg(nil, names, res)
}

// RecordProg is Record, plus the call-ordering evidence when p is known.
func (s *Stats) RecordProg(p *prog.Prog, names []string, res *queue.Result) []uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.execs++
	if res == nil || res.Status != queue.Success || res.Info == nil {
		s.failed++
		s.sampleCurve()
		return nil
	}
	if p != nil && len(p.Calls) == len(names) {
		codes := make([]int32, len(names))
		executed := make([]bool, len(names))
		for i := range names {
			if i < len(res.Info.Calls) && res.Info.Calls[i] != nil &&
				res.Info.Calls[i].Flags&flatrpc.CallFlagExecuted != 0 {
				codes[i] = res.Info.Calls[i].Error
				executed[i] = true
			}
		}
		s.orders.record(p, codes, executed)
	}
	var fresh []uint64
	add := func(cs *callStats, pc uint64) {
		cs.pcs[pc] = true
		if !s.pcs[pc] {
			s.pcs[pc] = true
			fresh = append(fresh, pc)
		}
	}
	for i, name := range names {
		cs := s.call(name)
		cs.execs++
		if i >= len(res.Info.Calls) || res.Info.Calls[i] == nil {
			continue
		}
		info := res.Info.Calls[i]
		if info.Flags&flatrpc.CallFlagExecuted == 0 {
			continue
		}
		cs.executed++
		if info.Flags&flatrpc.CallFlagFinished != 0 {
			cs.finished++
		}
		if info.Flags&flatrpc.CallFlagBlocked != 0 {
			cs.blocked++
		}
		cs.errors[info.Error]++
		for _, pc := range info.Cover {
			add(cs, pc)
		}
	}
	if extra := res.Info.Extra; extra != nil && len(extra.Cover) != 0 {
		cs := s.call(extraCall)
		for _, pc := range extra.Cover {
			add(cs, pc)
		}
	}
	s.sampleCurve()
	return fresh
}

func (s *Stats) sampleCurve() {
	if s.execs-s.lastCurv < curveStep && s.execs != 1 {
		return
	}
	s.lastCurv = s.execs
	s.curve = append(s.curve, CurvePoint{
		Execs:   s.execs,
		Seconds: time.Since(s.start).Seconds(),
		PCs:     len(s.pcs),
	})
}

func (s *Stats) Execs() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.execs
}

// PCs returns every covered PC, sorted.
func (s *Stats) PCs() []uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sortedPCs(s.pcs)
}

// CallPCs returns a copy of the PCs each call covered.
func (s *Stats) CallPCs() map[string]map[uint64]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	res := make(map[string]map[uint64]bool, len(s.calls))
	for name, cs := range s.calls {
		pcs := make(map[uint64]bool, len(cs.pcs))
		for pc := range cs.pcs {
			pcs[pc] = true
		}
		res[name] = pcs
	}
	return res
}

func sortedPCs(set map[uint64]bool) []uint64 {
	res := make([]uint64, 0, len(set))
	for pc := range set {
		res = append(res, pc)
	}
	sort.Slice(res, func(i, j int) bool { return res[i] < res[j] })
	return res
}

type Report struct {
	// State is "running" while the run is in progress (the file is rewritten
	// periodically, so a kernel panic leaves the last snapshot behind) and
	// "done" once the budget is spent.
	State      string       `json:"state"`
	Config     string       `json:"config"`
	KcovDevice string       `json:"kcov_device"`
	KextID     int          `json:"kext_id"`
	Seed       int64        `json:"seed"`
	Procs      int          `json:"procs"`
	Budget     Budget       `json:"budget"`
	Seconds    float64      `json:"seconds"`
	Execs      int          `json:"execs"`
	Failed     int          `json:"failed_execs"`
	PCs        int          `json:"pcs"`
	Corpus     int          `json:"corpus"`
	Calls      []CallReport `json:"calls"`
	Curve      []CurvePoint `json:"curve"`
	Functions  *FuncReport  `json:"functions,omitempty"`
	// FuncsNote says why Functions is missing (no kernel_obj, not Pishi, ...).
	FuncsNote string `json:"functions_note,omitempty"`
	// Disabled lists the calls the machine check turned off: they are in
	// enable_syscalls but never ran.
	Disabled []string `json:"disabled,omitempty"`
	// Orders lists calls whose results change once another call has succeeded
	// on the same connection first (orders.go).
	Orders []OrderEdge `json:"orders,omitempty"`
}

type Budget struct {
	Execs   int     `json:"execs,omitempty"`
	Seconds float64 `json:"seconds,omitempty"`
}

type CallReport struct {
	Name     string `json:"name"`
	Execs    int    `json:"execs"`
	Executed int    `json:"executed"`
	Finished int    `json:"finished"`
	Blocked  int    `json:"blocked,omitempty"`
	// OK is the share of executed calls that returned success.
	OK float64 `json:"ok"`
	// PCs is everything covered while this call ran; Unique is the part no
	// other call reached, i.e. what removing or breaking this call would lose.
	PCs    int          `json:"pcs"`
	Unique int          `json:"unique"`
	Errors []ErrorCount `json:"errors,omitempty"`
}

type ErrorCount struct {
	Code  int32  `json:"code"`
	Hex   string `json:"hex"`
	Name  string `json:"name,omitempty"`
	Count int    `json:"count"`
}

// Report builds the report from the current state. It is safe to call while
// the run is in progress.
func (s *Stats) Report() *Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	owners := make(map[uint64]int)
	for _, cs := range s.calls {
		for pc := range cs.pcs {
			owners[pc]++
		}
	}
	rep := &Report{
		Seconds: time.Since(s.start).Seconds(),
		Execs:   s.execs,
		Failed:  s.failed,
		PCs:     len(s.pcs),
		Calls:   []CallReport{},
		Curve:   append([]CurvePoint(nil), s.curve...),
	}
	for _, cs := range s.calls {
		cr := CallReport{
			Name:     cs.name,
			Execs:    cs.execs,
			Executed: cs.executed,
			Finished: cs.finished,
			Blocked:  cs.blocked,
			PCs:      len(cs.pcs),
		}
		for pc := range cs.pcs {
			if owners[pc] == 1 {
				cr.Unique++
			}
		}
		if cs.executed != 0 {
			cr.OK = float64(cs.errors[0]) / float64(cs.executed)
		}
		for code, n := range cs.errors {
			if code == 0 {
				continue
			}
			cr.Errors = append(cr.Errors, ErrorCount{
				Code:  code,
				Hex:   codeHex(code),
				Name:  codeName(code),
				Count: n,
			})
		}
		sort.Slice(cr.Errors, func(i, j int) bool {
			if cr.Errors[i].Count != cr.Errors[j].Count {
				return cr.Errors[i].Count > cr.Errors[j].Count
			}
			return cr.Errors[i].Code < cr.Errors[j].Code
		})
		rep.Calls = append(rep.Calls, cr)
	}
	sort.Slice(rep.Calls, func(i, j int) bool { return rep.Calls[i].Name < rep.Calls[j].Name })
	rep.Orders = s.orders.edges()
	return rep
}
