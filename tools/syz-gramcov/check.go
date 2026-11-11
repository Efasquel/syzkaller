// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// -check: compile the descriptions on disk, without building anything.
//
// It reads sys/<os>/*.txt and *.const the way syz-sysgen does and reports what
// would go wrong in the build or at run time, in seconds: syntax and type
// errors, calls the compiler silently drops because a const is missing for the
// arch, and enable_syscalls patterns that no longer match any call. The last
// two are not build errors -- syz-sysgen succeeds and the manager simply fuzzes
// less -- which is why they are worth a check of their own.

package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/google/syzkaller/pkg/ast"
	"github.com/google/syzkaller/pkg/compiler"
	"github.com/google/syzkaller/pkg/config"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/sys/targets"
)

type CheckResult struct {
	OK bool `json:"ok"`
	// Errors fail the build: syntax and type errors, and consts defined for
	// none of the arches (syz-sysgen rejects those too).
	Errors []string `json:"errors,omitempty"`
	// Warnings do not fail the build but lose calls, e.g. "unsupported
	// syscall: X due to missing const Y" -- syz-sysgen drops them silently.
	Warnings []string `json:"warnings,omitempty"`
	// Unsupported calls compile but are dropped from the target, nearly always
	// because a const they use is missing from the .const file for this arch.
	Unsupported []string `json:"unsupported,omitempty"`
	// MissingConsts maps a description file to the consts it uses that have no
	// value for this arch.
	MissingConsts map[string][]string `json:"missing_consts,omitempty"`
	// UnmatchedPatterns are enable_syscalls entries (with -config) that match
	// no supported call; syz-manager refuses to start on them.
	UnmatchedPatterns []string `json:"unmatched_patterns,omitempty"`
	// UnmatchedDisabled are disable_syscalls entries that match no call at all,
	// e.g. a quarantine of a call that was since renamed; syz-manager refuses
	// those as well.
	UnmatchedDisabled []string `json:"unmatched_disabled,omitempty"`
	Syscalls          int      `json:"syscalls"`
	Enabled           int      `json:"enabled,omitempty"`
}

func runCheck(srcDir, osName, arch, cfgFile string) (*CheckResult, error) {
	target := targets.Get(osName, arch)
	if target == nil {
		return nil, fmt.Errorf("unknown target %v/%v", osName, arch)
	}
	res := &CheckResult{MissingConsts: make(map[string][]string)}
	var msgs []string
	eh := func(pos ast.Pos, msg string) {
		msgs = append(msgs, fmt.Sprintf("%v: %v", pos, msg))
	}
	dir := filepath.Join(srcDir, "sys", osName)
	desc := ast.ParseGlob(filepath.Join(dir, "*.txt"), eh)
	if desc == nil {
		res.Errors = msgs
		return res, nil
	}
	constFile := compiler.DeserializeConstFile(filepath.Join(dir, "*.const"), eh)
	if constFile == nil {
		res.Errors = msgs
		return res, nil
	}
	consts := constFile.Arch(arch)
	// The compiler reports warnings through the same handler, and only when
	// compilation succeeds; on failure everything it reported is an error.
	prg := compiler.Compile(desc, consts, target, eh)
	if prg == nil {
		res.Errors = msgs
		return res, nil
	}
	res.Warnings = msgs
	fileConsts := compiler.ExtractConsts(desc, target, func(ast.Pos, string) {})
	for file, info := range fileConsts {
		for _, c := range info.Consts {
			if !constFile.ExistsAny(c.Name) {
				res.Errors = append(res.Errors,
					fmt.Sprintf("%v: %v is defined for none of the arches", c.Pos, c.Name))
				continue
			}
			if _, ok := consts[c.Name]; !ok && c.Used {
				res.MissingConsts[file] = append(res.MissingConsts[file], c.Name)
			}
		}
	}
	for file := range res.MissingConsts {
		sort.Strings(res.MissingConsts[file])
	}
	res.Syscalls = len(prg.Syscalls)
	for name := range prg.Unsupported {
		res.Unsupported = append(res.Unsupported, name)
	}
	sort.Strings(res.Unsupported)

	if cfgFile != "" {
		// Decoded only, not mgrconfig.LoadFile: that validates binaries and the
		// compiled-in target, and the point here is to check before anything is
		// built.
		var cfg mgrconfig.Config
		if err := config.LoadFile(cfgFile, &cfg); err != nil {
			return nil, err
		}
		enabled := make(map[string]bool)
		unsupported := make(map[string]bool)
		for _, pat := range cfg.EnabledSyscalls {
			n := 0
			for _, call := range prg.Syscalls {
				if mgrconfig.MatchSyscall(call.Name, pat) {
					enabled[call.Name] = true
					n++
				}
			}
			for what := range prg.Unsupported {
				// Keys are "<kind> <name>"; only syscalls can be enabled.
				name, ok := strings.CutPrefix(what, "syscall ")
				if ok && mgrconfig.MatchSyscall(name, pat) {
					unsupported[name] = true
				}
			}
			if n == 0 {
				res.UnmatchedPatterns = append(res.UnmatchedPatterns, pat)
			}
		}
		for _, pat := range cfg.DisabledSyscalls {
			n := 0
			for _, call := range prg.Syscalls {
				if mgrconfig.MatchSyscall(call.Name, pat) {
					n++
				}
			}
			if n == 0 {
				res.UnmatchedDisabled = append(res.UnmatchedDisabled, pat)
			}
		}
		for name := range enabled {
			for _, pat := range cfg.DisabledSyscalls {
				if mgrconfig.MatchSyscall(name, pat) {
					delete(enabled, name)
					break
				}
			}
		}
		res.Enabled = len(enabled)
		// With a config, only the unsupported calls it asks for matter, and only
		// the missing consts of the files that define them: the stock
		// descriptions have consts missing on some arch that nobody fuzzes.
		callFile := make(map[string]string)
		for _, node := range desc.Nodes {
			if call, ok := node.(*ast.Call); ok {
				callFile[call.Name.Name] = call.Pos.File
			}
		}
		res.Unsupported = res.Unsupported[:0]
		relevant := make(map[string]bool)
		for name := range unsupported {
			res.Unsupported = append(res.Unsupported, name)
			relevant[callFile[name]] = true
		}
		for name := range enabled {
			relevant[callFile[name]] = true
		}
		sort.Strings(res.Unsupported)
		for file := range res.MissingConsts {
			if !relevant[file] {
				delete(res.MissingConsts, file)
			}
		}
		var warnings []string
		for _, w := range res.Warnings {
			if relevant[w[:max(strings.IndexByte(w, ':'), 0)]] {
				warnings = append(warnings, w)
			}
		}
		res.Warnings = warnings
	}
	res.OK = len(res.Errors) == 0 && len(res.UnmatchedPatterns) == 0 && len(res.UnmatchedDisabled) == 0
	return res, nil
}
