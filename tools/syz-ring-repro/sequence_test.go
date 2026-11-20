// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/prog"
)

// fakeSession stands in for rpcserver.RunLocal: it polls the source the way the
// runner does, completes each program unless told it hangs, and on teardown
// completes whatever is still out with status Crashed -- what rpcserver's
// ShutdownInstance does to the request that was executing.
type fakeSession struct {
	mu          sync.Mutex
	order       []int
	maxOut      int
	hangAt      int // program index that never returns, -1 for none
	lostAt      int // program index completed as Crashed while the session is up, -1
	exitAfter   int // RunLocal returns (an executor death) after this many programs, -1
	teardownHit bool
}

func (f *fakeSession) run(t *testing.T, src *seqSource, ctx context.Context, errc chan<- error) {
	var out []*queue.Request
	done := 0
	for {
		select {
		case <-ctx.Done():
			for _, r := range out {
				f.mu.Lock()
				f.teardownHit = true
				f.mu.Unlock()
				r.Done(&queue.Result{Status: queue.Crashed})
			}
			errc <- nil
			return
		default:
		}
		if f.exitAfter >= 0 && done >= f.exitAfter {
			errc <- errors.New("executor process exited: signal: killed")
			return
		}
		for {
			req := src.Next()
			if req == nil {
				break
			}
			out = append(out, req)
		}
		f.mu.Lock()
		if len(out) > f.maxOut {
			f.maxOut = len(out)
		}
		f.mu.Unlock()
		if len(out) > 0 {
			idx := len(f.order)
			if idx == f.hangAt {
				time.Sleep(time.Millisecond)
				continue // never returns
			}
			r := out[0]
			out = out[1:]
			f.order = append(f.order, idx)
			status := queue.Success
			if idx == f.lostAt {
				status = queue.Crashed
			}
			r.Done(&queue.Result{Status: status})
			done++
		}
		time.Sleep(time.Millisecond)
	}
}

func runFake(t *testing.T, n int, f *fakeSession) (seqResult, error) {
	t.Helper()
	progs := make([]*prog.Prog, n)
	for i := range progs {
		progs[i] = &prog.Prog{}
	}
	src := newSeqSource(progs, flatrpc.ExecOpts{})
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go f.run(t, src, ctx, errc)
	return driveSequence(src, errc, cancel, 100*time.Millisecond, time.Second, time.Second)
}

// Every program runs, in order, and the next is handed out only once the
// previous one's result is back: never two programs out at once.
func TestSequenceRunsInOrderOneAtATime(t *testing.T) {
	f := &fakeSession{hangAt: -1, lostAt: -1, exitAfter: -1}
	res, err := runFake(t, 4, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Ran != 4 || res.Hung != -1 {
		t.Errorf("result = %+v, want 4 ran, none hung", res)
	}
	if want := []int{0, 1, 2, 3}; !equalInts(f.order, want) {
		t.Errorf("order = %v, want %v", f.order, want)
	}
	if f.maxOut != 1 {
		t.Errorf("%d programs were out at once, want 1", f.maxOut)
	}
}

// A program that never returns is the hang, reported by its index; the ones
// before it ran. The Crashed completion the teardown then delivers is not a
// result: before this, that completion turned every wedge into a clean probe.
func TestSequenceHangIsReportedDespiteTeardownCompletion(t *testing.T) {
	f := &fakeSession{hangAt: 2, lostAt: -1, exitAfter: -1}
	res, err := runFake(t, 4, f)
	if !errors.Is(err, errProgHang) {
		t.Fatalf("err = %v, want errProgHang", err)
	}
	if res.Hung != 2 || res.Ran != 2 {
		t.Errorf("result = %+v, want program 2 hung after 2 ran", res)
	}
	if !f.teardownHit {
		t.Error("the fake teardown never completed the hung request; the test proves nothing")
	}
}

// A program dropped by the session (Crashed while it is up) is an executor
// error, never a clean result.
func TestSequenceLostProgramIsAnError(t *testing.T) {
	f := &fakeSession{hangAt: -1, lostAt: 1, exitAfter: -1}
	res, err := runFake(t, 3, f)
	if err == nil || errors.Is(err, errProgHang) {
		t.Fatalf("err = %v, want an executor error", err)
	}
	if res.Hung != -1 {
		t.Errorf("Hung = %d, want -1", res.Hung)
	}
}

// The executor dying part-way is an error, not "the rest did not hang".
func TestSequenceExecutorDeathIsAnError(t *testing.T) {
	f := &fakeSession{hangAt: -1, lostAt: -1, exitAfter: 1}
	res, err := runFake(t, 3, f)
	if err == nil || errors.Is(err, errProgHang) {
		t.Fatalf("err = %v, want an executor error", err)
	}
	if res.Ran != 1 {
		t.Errorf("Ran = %d, want 1", res.Ran)
	}
}

// runProgramOnce is a one-program sequence: a hang still reads as errProgHang.
func TestRunProgramOnceIsAOneProgramSequence(t *testing.T) {
	old := execSequence
	t.Cleanup(func() { execSequence = old })
	var got int
	execSequence = func(_ *prog.Target, progs []*prog.Prog) (seqResult, error) {
		got = len(progs)
		return seqResult{Hung: 0}, errProgHang
	}
	if err := runProgramOnce(nil, &prog.Prog{}); !errors.Is(err, errProgHang) {
		t.Errorf("err = %v, want errProgHang", err)
	}
	if got != 1 {
		t.Errorf("ran %d programs, want 1", got)
	}
}
