// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Probe execution: an ordered list of programs run one after another inside ONE
// fresh executor session (one RunLocal), each as its own program, the next sent
// only once the previous one's result is back.
//
// One session per probe, not per program, is what lets an earlier ring slot
// leave process-held state (open user clients, mapped surfaces, a thread still
// blocked in the driver) for a later one -- the way the fuzzer ran them. A fresh
// session per PROBE keeps probes isolated from each other.
//
// A program that does not return within -prog_timeout is the hang: the driver
// stops there and reports its index. The deadline is per program and starts when
// the program is handed to the executor, so a long sequence is not mistaken for
// a hang and executor startup is not charged to the first program.
//
// What "returned" means matters. On Darwin the executor has no fork server: a
// program that overruns ProgramTimeoutMs (5s) is killed and restarted by the
// runner, which reports it normally -- that is a slow program, not a wedge. A
// wedged one never comes back at all (the runner blocks in waitpid on a child
// stuck in the kernel), and only our deadline sees it. When the deadline tears
// the session down, rpcserver completes the in-flight request with status
// Crashed. That completion is NOT a result: counting it as one (as the old
// single-program runner did) turns every wedge into a clean 20s probe.

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/syzkaller/pkg/csource"
	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/rpcserver"
	"github.com/google/syzkaller/pkg/tool"
	"github.com/google/syzkaller/pkg/vminfo"
	"github.com/google/syzkaller/prog"
)

// errProgHang is returned when a program did not finish within flagProgTimeout.
// It is a RESULT, not a failure: the program wedged a kernel thread and never
// returned, which is exactly what a driver hang looks like from here.
var errProgHang = errors.New("program did not return (hang)")

// seqResult is what one probe observed.
type seqResult struct {
	// Ran is how many programs returned a result.
	Ran int
	// Hung is the index (into the probe's program list) of the program that did
	// not return, or -1.
	Hung int
}

// execSequence runs progs in order in one fresh executor session. A variable so
// tests can substitute a fake executor.
var execSequence = runSequenceLocal

// seqOnSend, when set, is called with a program's index (into the probe's
// list) synchronously BEFORE that program is handed to the executor. It is how
// -crash-ring learns which slot was running when the box went down: a panic
// kills this process mid-probe, so the slot has to be on disk (fsync'd) before
// its program can run (ddState.AttemptingUnit). Set per probe (execProbe) and
// guarded by seqOnSendMu, which is held through the call: clearing the hook
// waits for one in progress, so it never runs after its probe returned.
var (
	seqOnSendMu sync.Mutex
	seqOnSend   func(idx int)
)

// notifySend runs the seqOnSend hook, if any, for program idx. seqSource.Next
// calls it; a fake executor in a test calls it before "running" a program.
func notifySend(idx int) {
	seqOnSendMu.Lock()
	defer seqOnSendMu.Unlock()
	if seqOnSend != nil {
		seqOnSend(idx)
	}
}

func setSeqOnSend(fn func(idx int)) {
	seqOnSendMu.Lock()
	seqOnSend = fn
	seqOnSendMu.Unlock()
}

// execProbe is execSequence with onSend (nil: none) as the seqOnSend hook for
// the duration of the probe.
func execProbe(target *prog.Target, progs []*prog.Prog, onSend func(idx int)) (seqResult, error) {
	if onSend == nil {
		return execSequence(target, progs)
	}
	setSeqOnSend(onSend)
	defer setSeqOnSend(nil)
	return execSequence(target, progs)
}

// failf ends the process with a message: tool.Failf, or in tests a panic the
// test recovers to simulate the exit (and the reboot that follows a hang).
var failf = tool.Failf

// teardownGrace bounds how long a probe waits for the executor session to shut
// down after it has its answer. A wedged child can keep RunLocal from ever
// returning; the answer is already known, so the probe does not wait on it.
var teardownGrace = 10 * time.Second

// startupTimeout bounds how long the executor may take to start and pass the
// machine check before the first program is handed out, and the gap between one
// result and the next program being taken. It is not a hang: no program is out.
func startupTimeout() time.Duration {
	return max(60*time.Second, 3*progTimeout())
}

func progTimeout() time.Duration {
	return time.Duration(*flagProgTimeout) * time.Second
}

// runProgramOnce runs a single program in a fresh executor session. nil on a
// clean return, errProgHang when it never returned, another error when the
// executor failed. A kernel panic reboots the machine and kills this process,
// so a crash never returns here -- it is observed via the checkpoint on the next
// boot.
func runProgramOnce(target *prog.Target, p *prog.Prog) error {
	_, err := execSequence(target, []*prog.Prog{p})
	return err
}

// flagProbeDir is where each probe's scratch working directory is made.
var flagProbeDir = flag.String("probe_dir", "", "parent of the scratch working directory each probe's "+
	"executor runs in (created per probe, removed after it). The executor makes a syzkaller.XXXXXX "+
	"dir in its cwd for every process it starts (~15 per probe, machine check included) and on "+
	"Darwin never removes them. Default: the system temp dir, never the job dir")

// withProbeScratch runs fn with a fresh scratch directory for the executor's
// cwd and removes it afterwards, whatever fn returned -- including after a hang,
// when the wedged child may still have its cwd there (removing it is fine; the
// child is stuck in the kernel). Nothing a probe's executor creates outlives the
// probe, and none of it lands in the job dir.
func withProbeScratch(fn func(dir string) (seqResult, error)) (seqResult, error) {
	dir, err := os.MkdirTemp(*flagProbeDir, "syz-ring-repro-probe-")
	if err != nil {
		return seqResult{Hung: -1}, fmt.Errorf("probe scratch dir: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			log.Logf(0, "  (could not remove probe scratch %s: %v)", dir, err)
		}
	}()
	return fn(dir)
}

func runSequenceLocal(target *prog.Target, progs []*prog.Prog) (seqResult, error) {
	sandbox, err := flatrpc.SandboxToFlags(*flagSandbox)
	if err != nil {
		return seqResult{Hung: -1}, err
	}
	env := sandbox
	if *flagDebug {
		env |= flatrpc.ExecEnvDebug
	}
	src := newSeqSource(progs, flatrpc.ExecOpts{
		EnvFlags:   env,
		ExecFlags:  flatrpc.ExecFlagThreaded | flatrpc.ExecFlagDedupCover,
		SandboxArg: int64(*flagSandboxArg),
	})
	executor := resolveExecutor()
	return withProbeScratch(func(dir string) (seqResult, error) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cfg, err := probeConfig(target, src, sandbox, executor, dir)
		if err != nil {
			return seqResult{Hung: -1}, err
		}
		errc := make(chan error, 1)
		go func() { errc <- rpcserver.RunLocal(ctx, cfg) }()
		return driveSequence(src, errc, cancel, progTimeout(), startupTimeout(), teardownGrace)
	})
}

// probeConfig is the RunLocal config of one probe: its executor runs in dir.
// The executor path is made absolute, since exec resolves a relative path
// against the command's Dir, which is now the scratch dir.
func probeConfig(target *prog.Target, src *seqSource, sandbox flatrpc.ExecEnv, executor,
	dir string) (*rpcserver.LocalConfig, error) {
	if strings.ContainsRune(executor, filepath.Separator) {
		abs, err := filepath.Abs(executor)
		if err != nil {
			return nil, err
		}
		executor = abs
	}
	return &rpcserver.LocalConfig{
		Config: rpcserver.Config{
			Config: vminfo.Config{
				Target:     target,
				VMType:     "none",
				Features:   flatrpc.AllFeatures,
				Debug:      *flagDebug,
				Sandbox:    sandbox,
				SandboxArg: int64(*flagSandboxArg),
				KcovDevice: *flagKcovDevice,
			},
			Procs:      1,
			Slowdown:   *flagSlowdown,
			KcovDevice: *flagKcovDevice,
			KextID:     *flagKextID,
		},
		Executor:         executor,
		Dir:              dir,
		HandleInterrupts: true,
		MachineChecked:   src.machineChecked,
		OutputWriter:     os.Stderr,
	}, nil
}

const (
	evSent = iota // program idx was handed to the executor
	evDone        // program idx returned a result
	evLost        // program idx was dropped by a session teardown (no result)
)

type seqEvent struct {
	kind   int
	idx    int
	status queue.Status
	err    error
}

// seqSource is a queue.Source yielding progs one at a time: the next program is
// handed out only after the previous one's result came back.
type seqSource struct {
	progs  []*prog.Prog
	opts   flatrpc.ExecOpts
	events chan seqEvent

	mu      sync.Mutex
	next    int
	waiting bool
}

func newSeqSource(progs []*prog.Prog, opts flatrpc.ExecOpts) *seqSource {
	return &seqSource{progs: progs, opts: opts, events: make(chan seqEvent, 4*len(progs)+8)}
}

func (s *seqSource) machineChecked(features flatrpc.Feature, _ map[*prog.Syscall]bool) queue.Source {
	s.opts.EnvFlags |= csource.FeaturesToFlags(features, nil)
	return queue.DefaultOpts(s, s.opts)
}

// emit never blocks: the buffer covers every event a probe can produce, and a
// request re-delivered by rpcserver's retry layer must not wedge its caller.
func (s *seqSource) emit(ev seqEvent) {
	select {
	case s.events <- ev:
	default:
	}
}

func (s *seqSource) Next() *queue.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.waiting || s.next >= len(s.progs) {
		return nil
	}
	idx := s.next
	s.next++
	s.waiting = true
	// Before the program leaves: what is recorded here survives a panic in it.
	notifySend(idx)
	req := &queue.Request{Prog: s.progs[idx]}
	req.OnDone(func(_ *queue.Request, res *queue.Result) bool {
		ev := seqEvent{kind: evDone, idx: idx, status: queue.Crashed}
		if res != nil {
			ev.status, ev.err = res.Status, res.Err
		}
		if ev.status == queue.Crashed || ev.status == queue.Restarted {
			ev.kind = evLost
		}
		// Emit before releasing the next program, under the lock, so the driver
		// always sees done(i) before sent(i+1).
		s.mu.Lock()
		s.emit(ev)
		if ev.kind == evDone {
			s.waiting = false
		}
		s.mu.Unlock()
		return true
	})
	s.emit(seqEvent{kind: evSent, idx: idx})
	return req
}

// driveSequence waits for src's programs to run, one deadline per program, and
// returns what happened. cancel stops the executor session; errc delivers
// RunLocal's return. It never waits on teardown for longer than grace.
func driveSequence(src *seqSource, errc <-chan error, cancel func(),
	progDeadline, idleDeadline, grace time.Duration) (seqResult, error) {
	res := seqResult{Hung: -1}
	n := len(src.progs)
	if n == 0 {
		cancel()
		return res, nil
	}
	timer := time.NewTimer(idleDeadline)
	defer timer.Stop()
	cur := -1 // the program out at the executor, or -1
	finish := func(err error) (seqResult, error) {
		cancel()
		select {
		case <-errc:
		case <-time.After(grace):
			log.Logf(0, "  (executor session did not shut down within %v; not waiting for it)", grace)
		}
		return res, err
	}
	handle := func(ev seqEvent) (bool, error) {
		switch ev.kind {
		case evSent:
			cur = ev.idx
			resetTimer(timer, progDeadline)
		case evDone:
			cur = -1
			if ev.status == queue.ExecFailure {
				// The executor could not run it (e.g. a malformed program). That
				// is not "ran and did not hang": refuse to count the probe.
				return true, fmt.Errorf("program %d of %d failed to execute: %v", ev.idx+1, n, ev.err)
			}
			res.Ran++
			if res.Ran == n {
				return true, nil
			}
			resetTimer(timer, idleDeadline)
		case evLost:
			return true, fmt.Errorf("the executor session dropped program %d of %d (%v)",
				ev.idx+1, n, ev.status)
		}
		return false, nil
	}
	for {
		select {
		case ev := <-src.events:
			if stop, err := handle(ev); stop {
				return finish(err)
			}
		case err := <-errc:
			// The session ended on its own. A result may still be queued behind it.
			for {
				select {
				case ev := <-src.events:
					if stop, herr := handle(ev); stop {
						cancel()
						return res, herr
					}
					continue
				default:
				}
				break
			}
			cancel()
			if err == nil {
				err = errors.New("executor exited")
			}
			return res, fmt.Errorf("executor session ended after %d of %d programs: %w", res.Ran, n, err)
		case <-timer.C:
			if cur >= 0 {
				res.Hung = cur
				return finish(errProgHang)
			}
			return finish(fmt.Errorf("the executor did not take program %d of %d within %v",
				res.Ran+1, n, idleDeadline))
		}
	}
}

func resetTimer(t *time.Timer, d time.Duration) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
}
