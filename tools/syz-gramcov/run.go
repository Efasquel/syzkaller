// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// The evaluation run: a short syz-manager-like fuzzing session, VM-less.
//
// It drives pkg/fuzzer -- the same generation, mutation, triage and choice
// table the manager uses -- over the config's enabled calls, so what it
// measures is how far the real fuzzer gets with a grammar, not how far a
// simplified loop would. The differences from a manager run are only the ones
// that make runs comparable: an empty corpus (unless -seeds), a fixed seed, a
// fixed budget, one proc by default, and no hub, dashboard or repro.
//
// Everything it learns goes to -out as it happens, because this runs on bare
// metal and the next program may take the machine down:
//
//	ring/slot_NNNN.syz  the last programs, fsync'd before they run (the
//	                    manager's ring_buffer format, so syz-ring-repro takes it)
//	cover.log           every new PC, fsync'd per program ("0x%x\n", as cover_log)
//	report.json         rewritten every few seconds; state "running" until done
//	corpus/             the corpus programs, written at the end

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/syzkaller/pkg/corpus"
	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/rpcserver"
	"github.com/google/syzkaller/pkg/vminfo"
	"github.com/google/syzkaller/prog"
)

const (
	ringSize       = 64
	reportInterval = 5 * time.Second
)

type RunParams struct {
	Config      *mgrconfig.Config
	ConfigPath  string
	Out         string
	Executor    string
	Execs       int
	Duration    time.Duration
	Seed        int64
	Seeds       string // directory of .syz programs to start the corpus from
	Cover       bool
	Funcs       bool
	Debug       bool
	FuncsReason string // why the function report is off, when it is
	// ProgramTimeout replaces the executor's per-program timeout when > 0 (see
	// rpcserver.Config.ProgramTimeout): a shorter one bounds what a blocking call
	// costs each program that holds it.
	ProgramTimeout time.Duration
}

type runner struct {
	p        *RunParams
	stats    *Stats
	ring     *rpcserver.RingBuffer
	coverLog *os.File
	cancel   context.CancelFunc
	start    time.Time

	mu       sync.Mutex
	fuzzer   *fuzzer.Fuzzer
	disabled []string

	nextID   atomic.Int64
	stopping atomic.Bool
}

func runEval(p *RunParams) error {
	cfg := p.Config
	if err := os.MkdirAll(p.Out, 0755); err != nil {
		return err
	}
	ring, err := rpcserver.NewRingBuffer(filepath.Join(p.Out, "ring"), ringSize)
	if err != nil {
		return err
	}
	coverLog, err := os.Create(filepath.Join(p.Out, "cover.log"))
	if err != nil {
		return err
	}
	defer coverLog.Close()
	execDir := filepath.Join(p.Out, "exec")
	if err := os.MkdirAll(execDir, 0755); err != nil {
		return err
	}
	// The executor leaves its sandbox dirs in its cwd.
	defer os.RemoveAll(execDir)
	executor, err := stageExecutor(p.Executor, cfg.ExecutorName, execDir)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &runner{
		p:        p,
		stats:    NewStats(),
		ring:     ring,
		coverLog: coverLog,
		cancel:   cancel,
		start:    time.Now(),
	}
	if p.Duration != 0 {
		go func() {
			select {
			case <-time.After(p.Duration):
				r.stop()
			case <-ctx.Done():
			}
		}()
	}
	snapshotDone := make(chan struct{})
	go func() {
		r.snapshotLoop(ctx)
		close(snapshotDone)
	}()

	features := flatrpc.AllFeatures
	if !cfg.Experimental.RemoteCover {
		features &= ^flatrpc.FeatureExtraCoverage
	}
	features &= ^flatrpc.FeatureMemoryDump
	sandbox, err := flatrpc.SandboxToFlags(cfg.Sandbox)
	if err != nil {
		return err
	}
	lcfg := &rpcserver.LocalConfig{
		Config: rpcserver.Config{
			Config: vminfo.Config{
				Target:     cfg.Target,
				VMType:     "none",
				Features:   features,
				Syscalls:   cfg.Syscalls,
				Debug:      p.Debug,
				Cover:      p.Cover,
				Sandbox:    sandbox,
				SandboxArg: cfg.SandboxArg,
				KcovDevice: cfg.KextCoverage.KcovDevice,
			},
			Procs:          cfg.Procs,
			Slowdown:       cfg.Timeouts.Slowdown,
			ProgramTimeout: p.ProgramTimeout,
			KcovDevice:     cfg.KextCoverage.KcovDevice,
			KextID:         cfg.KextCoverage.KextID,
		},
		Executor:         executor,
		Dir:              execDir,
		HandleInterrupts: true,
		MachineChecked: func(features flatrpc.Feature, syscalls map[*prog.Syscall]bool) queue.Source {
			return r.machineChecked(ctx, features, syscalls)
		},
		OutputWriter: os.Stderr,
	}
	runErr := rpcserver.RunLocal(ctx, lcfg)
	if r.stopping.Load() {
		// Cancelling the context is how the budget ends the run, and the
		// executor going away mid-request is the expected consequence.
		runErr = nil
	}
	cancel()
	// A "running" snapshot must not land on top of the final report.
	<-snapshotDone
	state := "done"
	if runErr != nil {
		state = "failed"
	}
	if err := r.finish(state); err != nil {
		return err
	}
	return runErr
}

func (r *runner) machineChecked(ctx context.Context, features flatrpc.Feature,
	syscalls map[*prog.Syscall]bool) queue.Source {
	cfg := r.p.Config
	var names []string
	for call := range syscalls {
		names = append(names, call.Name)
	}
	r.stats.Seed(names)
	var disabled []string
	for _, id := range cfg.Syscalls {
		if call := cfg.Target.Syscalls[id]; !syscalls[call] {
			disabled = append(disabled, call.Name)
		}
	}
	sort.Strings(disabled)
	log.Logf(0, "machine check: %v calls enabled, %v disabled", len(syscalls), len(disabled))
	for _, name := range disabled {
		log.Logf(0, "  disabled: %v", name)
	}

	fz := fuzzer.NewFuzzer(ctx, &fuzzer.Config{
		Corpus:        corpus.NewCorpus(ctx),
		Coverage:      r.p.Cover,
		Comparisons:   features&flatrpc.FeatureComparisons != 0,
		Collide:       true,
		EnabledCalls:  syscalls,
		NoMutateCalls: cfg.NoMutateCalls,
		Logf: func(level int, msg string, args ...any) {
			if level == 0 {
				log.Logf(level, msg, args...)
			}
		},
	}, rand.New(rand.NewSource(r.p.Seed)), cfg.Target)
	if r.p.Seeds != "" {
		candidates, err := loadSeeds(cfg.Target, r.p.Seeds, syscalls)
		if err != nil {
			log.Logf(0, "seeds: %v", err)
		}
		log.Logf(0, "seeds: %v programs from %v", len(candidates), r.p.Seeds)
		fz.AddCandidates(candidates)
	}
	r.mu.Lock()
	r.fuzzer = fz
	r.disabled = disabled
	r.mu.Unlock()

	opts := fuzzer.DefaultExecOpts(cfg, features, r.p.Debug)
	// Every execution reports its PCs, not only triage: per-call coverage is
	// the point of the run, and on a kext the PC sets are small.
	if r.p.Cover {
		opts.ExecFlags |= flatrpc.ExecFlagCollectCover
	}
	return queue.DefaultOpts(r, opts)
}

func (r *runner) Next() *queue.Request {
	if r.stopping.Load() {
		return nil
	}
	r.mu.Lock()
	fz := r.fuzzer
	r.mu.Unlock()
	req := fz.Next()
	if req == nil || req.Type != flatrpc.RequestTypeProgram || req.Prog == nil {
		return req
	}
	r.ring.WriteSync(int(r.nextID.Add(1)), req.Prog.Serialize())
	names := make([]string, len(req.Prog.Calls))
	for i, c := range req.Prog.Calls {
		names[i] = c.Meta.Name
	}
	p := req.Prog
	req.OnDone(func(_ *queue.Request, res *queue.Result) bool {
		r.onDone(p, names, res)
		return true
	})
	return req
}

func (r *runner) onDone(p *prog.Prog, names []string, res *queue.Result) {
	before := r.stats.Execs()
	fresh := r.stats.RecordProg(p, names, res)
	if len(fresh) != 0 {
		for _, pc := range fresh {
			fmt.Fprintf(r.coverLog, "0x%x\n", pc)
		}
		if err := r.coverLog.Sync(); err != nil {
			log.Logf(0, "failed to fsync cover.log: %v", err)
		}
	}
	if r.p.Execs != 0 && before+1 >= r.p.Execs {
		r.stop()
	}
}

func (r *runner) stop() {
	if !r.stopping.Swap(true) {
		log.Logf(0, "budget spent after %v execs, %v", r.stats.Execs(), time.Since(r.start).Round(time.Second))
		r.cancel()
	}
}

func (r *runner) snapshotLoop(ctx context.Context) {
	ticker := time.NewTicker(reportInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.writeReport(r.report("running", false)); err != nil {
				log.Logf(0, "failed to write report: %v", err)
			}
		}
	}
}

func (r *runner) report(state string, final bool) *Report {
	rep := r.stats.Report()
	cfg := r.p.Config
	rep.State = state
	rep.Config = r.p.ConfigPath
	rep.KcovDevice = cfg.KextCoverage.KcovDevice
	rep.KextID = cfg.KextCoverage.KextID
	rep.Seed = r.p.Seed
	rep.Procs = cfg.Procs
	rep.Budget = Budget{Execs: r.p.Execs, Seconds: r.p.Duration.Seconds()}
	r.mu.Lock()
	rep.Disabled = r.disabled
	if r.fuzzer != nil {
		rep.Corpus = len(r.fuzzer.Config.Corpus.Items())
	}
	r.mu.Unlock()
	if final {
		rep.FuncsNote = r.p.FuncsReason
		if r.p.Funcs {
			fi, err := loadFuncIndex(cfg)
			if err != nil {
				rep.FuncsNote = fmt.Sprintf("function report unavailable: %v", err)
			} else {
				rep.Functions = fi.report(r.stats.PCs(), r.stats.CallPCs())
			}
		}
	}
	return rep
}

func (r *runner) writeReport(rep *Report) error {
	data, err := json.MarshalIndent(rep, "", "\t")
	if err != nil {
		return err
	}
	return osutil.WriteFileAtomically(filepath.Join(r.p.Out, "report.json"), data)
}

func (r *runner) finish(state string) error {
	r.mu.Lock()
	fz := r.fuzzer
	r.mu.Unlock()
	if fz != nil {
		dir := filepath.Join(r.p.Out, "corpus")
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		for _, item := range fz.Config.Corpus.Items() {
			file := filepath.Join(dir, item.Sig+".syz")
			if err := osutil.WriteFile(file, item.Prog.Serialize()); err != nil {
				return err
			}
		}
	}
	rep := r.report(state, true)
	log.Logf(0, "%v: %v execs, %v PCs, corpus %v", state, rep.Execs, rep.PCs, rep.Corpus)
	return r.writeReport(rep)
}

func loadSeeds(target *prog.Target, dir string, enabled map[*prog.Syscall]bool) ([]fuzzer.Candidate, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.syz"))
	if err != nil {
		return nil, err
	}
	var res []fuzzer.Candidate
	var errs []string
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		p, err := target.Deserialize(data, prog.NonStrict)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%v: %v", filepath.Base(file), err))
			continue
		}
		ok := true
		for _, c := range p.Calls {
			if !enabled[c.Meta] {
				errs = append(errs, fmt.Sprintf("%v: %v is not enabled", filepath.Base(file), c.Meta.Name))
				ok = false
				break
			}
		}
		if ok {
			res = append(res, fuzzer.Candidate{Prog: p})
		}
	}
	if len(errs) != 0 {
		return res, fmt.Errorf("skipped %v seeds:\n\t%v", len(errs), strings.Join(errs, "\n\t"))
	}
	return res, nil
}

// stageExecutor returns the binary to exec. Some IOKit drivers only hand a user
// client to a process with an expected name, and Darwin takes p_comm from the
// executed file, so executor_name means executing a renamed copy (see
// tools/syz-ring-repro/execname.go for the measurements behind this).
func stageExecutor(executor, name, dir string) (string, error) {
	if name == "" {
		return executor, nil
	}
	if filepath.Base(name) != name {
		return "", fmt.Errorf("executor_name must be a bare filename, not a path: %q", name)
	}
	dst, err := filepath.Abs(filepath.Join(dir, name))
	if err != nil {
		return "", err
	}
	if err := osutil.CopyFile(executor, dst); err != nil {
		return "", fmt.Errorf("staging the executor as %q: %w", name, err)
	}
	if err := os.Chmod(dst, 0755); err != nil {
		return "", err
	}
	log.Logf(0, "executing as %q", name)
	return dst, nil
}
