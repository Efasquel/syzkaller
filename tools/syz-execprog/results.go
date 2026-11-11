// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"

	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/prog"
)

// resultsWriter appends one JSON line per executed program, so a replay of a
// fixed program set can be scored offline: which calls ran, what each returned,
// and which PCs each reached. Lines are fsync'd one by one because the run may
// end in a kernel panic, and the lines before it are the evidence.
type resultsWriter struct {
	mu    sync.Mutex
	f     *os.File
	index map[*prog.Prog]int
}

type callResult struct {
	Name     string   `json:"name"`
	Executed bool     `json:"executed"`
	Finished bool     `json:"finished"`
	Blocked  bool     `json:"blocked,omitempty"`
	Errno    int32    `json:"errno"`
	Cover    []uint64 `json:"cover,omitempty"`
}

type progResult struct {
	// Prog is the program's index in the input files, in load order; -1 for a
	// program not read from them (stress mode).
	Prog   int          `json:"prog"`
	Status string       `json:"status"`
	Err    string       `json:"err,omitempty"`
	Calls  []callResult `json:"calls,omitempty"`
}

func newResultsWriter(path string, progs []*prog.Prog) (*resultsWriter, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("failed to open results file: %w", err)
	}
	index := make(map[*prog.Prog]int, len(progs))
	for i, p := range progs {
		index[p] = i
	}
	return &resultsWriter{f: f, index: index}, nil
}

func (w *resultsWriter) write(p *prog.Prog, res *queue.Result) {
	idx, ok := w.index[p]
	if !ok {
		idx = -1
	}
	out := progResult{Prog: idx, Status: res.Status.String()}
	if res.Err != nil {
		out.Err = res.Err.Error()
	}
	if res.Info != nil {
		for i, inf := range res.Info.Calls {
			cr := callResult{Errno: inf.Error}
			if i < len(p.Calls) {
				cr.Name = p.Calls[i].Meta.Name
			}
			cr.Executed = inf.Flags&flatrpc.CallFlagExecuted != 0
			cr.Finished = inf.Flags&flatrpc.CallFlagFinished != 0
			cr.Blocked = inf.Flags&flatrpc.CallFlagBlocked != 0
			cr.Cover = inf.Cover
			out.Calls = append(out.Calls, cr)
		}
	}
	data, err := json.Marshal(out)
	if err != nil {
		panic(err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := w.f.Write(append(data, '\n')); err != nil {
		fmt.Fprintf(os.Stderr, "failed to write results: %v\n", err)
		return
	}
	w.f.Sync()
}

func (w *resultsWriter) close() {
	w.f.Close()
}
