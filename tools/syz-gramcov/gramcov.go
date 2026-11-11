// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// syz-gramcov measures how much kext coverage a set of descriptions reaches,
// so descriptions can be improved with coverage as the feedback.
//
// It has two modes, matching the two costs of trying a grammar change:
//
//	syz-gramcov -check [-config mgr.cfg] [-json]
//	    Compile sys/<os>/*.txt from disk. Seconds, runs nothing. Reports
//	    compile errors, calls dropped for missing consts, and enable_syscalls
//	    patterns that no longer match.
//
//	syz-gramcov -config mgr.cfg -out dir [-execs N] [-duration D] [-seed S]
//	    Fuzz the config's enabled calls on this machine for a fixed budget
//	    and write a per-call, per-function coverage report to dir/report.json.
//	    The grammar is the one compiled into this binary, so rebuild it after
//	    editing descriptions (scripts/gramcov.py does both).
//
// The coverage device and kext id come from the config's kext_coverage and can
// be overridden (-kcov_device /dev/pishi or /dev/kextfuzz, -kext_id). The
// function report needs the Boot Kernel Collection (kernel_obj or -kernel_obj)
// and is skipped without it.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/tool"
	_ "github.com/google/syzkaller/sys"
)

var (
	flagCheck = flag.Bool("check", false, "compile the descriptions on disk and report problems, run nothing")
	flagSrc   = flag.String("src", ".", "with -check, root of the syzkaller tree holding sys/<os>/")
	flagOS    = flag.String("os", "darwin", "with -check, target os")
	flagArch  = flag.String("arch", runtime.GOARCH, "with -check, target arch (its .const values are used)")
	flagJSON  = flag.Bool("json", false, "with -check, print the result as JSON")

	flagConfig   = flag.String("config", "", "manager config: enable/disable_syscalls, kext_coverage, sandbox, executor_name")
	flagOut      = flag.String("out", "", "directory for the run's report, cover log, ring buffer and corpus")
	flagExecs    = flag.Int("execs", 3000, "stop after this many executions (0 = no limit)")
	flagDuration = flag.Duration("duration", 0, "stop after this long (0 = no limit)")
	flagSeed     = flag.Int64("seed", 1, "fuzzer random seed; keep it fixed to compare grammars")
	flagProcs    = flag.Int("procs", 1, "executor procs (0 = the config's). 1 makes the ring buffer's last "+
		"program the one that was running when the machine went down")
	flagKcovDev   = flag.String("kcov_device", "", "override kext_coverage.kcov_device (/dev/pishi, /dev/kextfuzz)")
	flagKextID    = flag.Int("kext_id", 0, "override kext_coverage.kext_id (Pishi only)")
	flagKernelObj = flag.String("kernel_obj", "", "Boot Kernel Collection file for the function report "+
		"(overrides the config's kernel_obj/kernel_obj_file)")
	flagCover = flag.Bool("cover", true, "collect coverage; false records only per-call results, which "+
		"needs no coverage device")
	flagFuncs    = flag.Bool("funcs", true, "add the function report when a kernel object is available")
	flagSeeds    = flag.String("seeds", "", "directory of .syz programs to start the corpus from")
	flagExecutor = flag.String("executor", "", "syz-executor to run (default: the config's syzkaller bin)")
	flagDebug    = flag.Bool("debug", false, "executor debug output")
	flagProgTO   = flag.Duration("program_timeout", 0, "replace the executor's per-program timeout "+
		"(default 5s). It waits for a call that has not returned until 1/6 of it after the program "+
		"started, so a shorter one bounds what a blocking call costs each program holding it")
	flagBlocks = flag.String("blocks", "", "with -config, print every instrumented basic block of the kext "+
		"with this bundle id (e.g. com.apple.iokit.IOHIDFamily) in the config's kernel_obj, one 0x%x PC "+
		"per line, the same values a run covers, and exit; runs nothing")
)

func main() {
	defer tool.Init()()
	if *flagCheck {
		os.Exit(check())
	}
	if *flagBlocks != "" {
		os.Exit(blocks())
	}
	if *flagConfig == "" || *flagOut == "" {
		tool.Failf("need -config and -out (or -check)")
	}
	if *flagExecs == 0 && *flagDuration == 0 {
		tool.Failf("need a budget: -execs and/or -duration")
	}
	cfg, err := mgrconfig.LoadFile(*flagConfig)
	if err != nil {
		tool.Failf("%v\n(an unknown enabled syscall means this binary predates the descriptions: rebuild it)", err)
	}
	p := &RunParams{
		Config:     cfg,
		ConfigPath: *flagConfig,
		Out:        *flagOut,
		Executor:   cfg.ExecutorBin,
		Execs:      *flagExecs,
		Duration:   *flagDuration,
		Seed:       *flagSeed,
		Seeds:      *flagSeeds,
		Funcs:      *flagFuncs,
		Debug:      *flagDebug,

		ProgramTimeout: *flagProgTO,
	}
	if *flagExecutor != "" {
		p.Executor = *flagExecutor
	}
	if *flagProcs != 0 {
		cfg.Procs = *flagProcs
	}
	if *flagKcovDev != "" {
		cfg.KextCoverage.KcovDevice = *flagKcovDev
	}
	if *flagKextID != 0 {
		cfg.KextCoverage.KextID = *flagKextID
	}
	p.Cover = *flagCover
	cfg.Cover = p.Cover
	dev := cfg.KextCoverage.KcovDevice
	if !p.Cover {
		dev = ""
		cfg.KextCoverage.KcovDevice = ""
		p.Funcs = false
	} else if dev == "" {
		tool.Failf("no coverage device: set kext_coverage.kcov_device in the config or pass -kcov_device " +
			"(or -cover=false for per-call results only)")
	} else if _, err := os.Stat(dev); err != nil {
		tool.Failf("coverage device %v: %v (is the Pishi/KextFuzz kext loaded?)", dev, err)
	}
	if *flagKernelObj != "" {
		cfg.KernelObj = filepath.Dir(*flagKernelObj)
		cfg.KernelObjFile = filepath.Base(*flagKernelObj)
	}
	if !p.Cover {
		p.FuncsReason = "no coverage collected (-cover=false)"
	} else if p.Funcs && cfg.KernelObj == "" {
		p.Funcs = false
		p.FuncsReason = "no function report: kernel_obj is not set (pass -kernel_obj <BKC>)"
	} else if !p.Funcs {
		p.FuncsReason = "function report disabled (-funcs=false)"
	}
	log.Logf(0, "%v calls, device %v, kext id %v, budget %v execs / %v, seed %v, procs %v",
		len(cfg.Syscalls), dev, cfg.KextCoverage.KextID, p.Execs, p.Duration, p.Seed, cfg.Procs)
	if err := runEval(p); err != nil {
		tool.Fail(err)
	}
}

// blocks prints the denominator of a kext's coverage: every basic block the
// Pishi BKC instruments in it. Covered PCs are a subset of this list.
func blocks() int {
	if *flagConfig == "" {
		tool.Failf("-blocks needs -config (for kernel_obj)")
	}
	cfg, err := mgrconfig.LoadFile(*flagConfig)
	if err != nil {
		tool.Fail(err)
	}
	fi, err := loadFuncIndex(cfg)
	if err != nil {
		tool.Fail(err)
	}
	for _, unit := range fi.impl.Units {
		if unit.Name != *flagBlocks {
			continue
		}
		w := bufio.NewWriter(os.Stdout)
		for _, pc := range unit.PCs {
			fmt.Fprintf(w, "0x%x\n", pc)
		}
		w.Flush()
		return 0
	}
	tool.Failf("no unit %q in %v", *flagBlocks, cfg.KernelObjFile)
	return 1
}

func check() int {
	res, err := runCheck(*flagSrc, *flagOS, *flagArch, *flagConfig)
	if err != nil {
		tool.Fail(err)
	}
	if *flagJSON {
		data, err := json.MarshalIndent(res, "", "\t")
		if err != nil {
			tool.Fail(err)
		}
		fmt.Printf("%s\n", data)
	} else {
		printCheck(res)
	}
	if !res.OK {
		return 1
	}
	return 0
}

func printCheck(res *CheckResult) {
	for _, e := range res.Errors {
		fmt.Printf("error: %v\n", e)
	}
	for _, pat := range res.UnmatchedPatterns {
		fmt.Printf("error: enable_syscalls entry %q matches no supported call\n", pat)
	}
	for _, pat := range res.UnmatchedDisabled {
		fmt.Printf("error: disable_syscalls entry %q matches no call\n", pat)
	}
	for _, w := range res.Warnings {
		fmt.Printf("warning: %v\n", w)
	}
	for _, name := range res.Unsupported {
		fmt.Printf("warning: %v is dropped (unsupported on %v/%v)\n", name, *flagOS, *flagArch)
	}
	for file, consts := range res.MissingConsts {
		fmt.Printf("warning: %v: no %v value for %v\n", file, *flagArch, consts)
	}
	if res.OK {
		fmt.Printf("ok: %v calls compiled", res.Syscalls)
		if *flagConfig != "" {
			fmt.Printf(", %v enabled by %v", res.Enabled, filepath.Base(*flagConfig))
		}
		fmt.Printf("\n")
	}
}
