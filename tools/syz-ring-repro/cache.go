// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// The probe-result cache (-result_cache FILE): what a probe did, shared across
// the hang-triage jobs of one campaign item, so a hang or panic another job
// already paid a reboot for is not paid for again.
//
// Key: probeKey (multislot.go) -- sha256 of the serialized program for a
// one-program probe, sha256 of the ordered list of progHash for several.
// Value: the outcome ("hang", "crash:<sig>", "clean"), the boot epoch and time
// it was observed, the job that observed it, and for a hang the index of the
// program in the probe that never returned.
//
// The rules, which are about cost and trust:
//
//   - POSITIVE outcomes (hang, crash) are reused across jobs: the probe is
//     skipped and counted as observed, without a reboot. A positive is an event
//     that happened; seeing it again would cost a reboot and say nothing new.
//   - CLEAN outcomes are recorded for statistics but NEVER skip a probe in
//     another job. "Did not hang" depends on state the cache cannot key
//     (boot age, what ran before), and a stale negative silently steers the
//     search away from the answer. Within one job the checkpoint memo already
//     covers clean results.
//   - A clean observation never overwrites a positive one (it bumps CleanSeen,
//     which marks the positive as flaky); a positive overwrites a clean one.
//   - Verification never reads the cache: a culprit is confirmed only by
//     hanging again, on device, as the first probe of a fresh boot.
//
// The file also lists VERIFIED culprits ("culprits"), which the known-culprit
// fast path (ringhang.go) matches against a new hang's ring before any probe.
//
// Format (JSON):
//
//	{"version": 1,
//	 "probes":   {"<key>": {"outcome": "hang", "hung_index": 2, "boot": 1.7e9,
//	                         "at": 1.7e9, "job": "t4", "clean_seen": 0}, ...},
//	 "culprits": [{"id": "ab12...", "slot_hashes": ["<progHash>", ...],
//	               "merged_hash": "<progHash>", "program": "/abs/culprit.syz",
//	               "format": "syz", "job": "t4", "at": 1.7e9}, ...]}
//
// Every update is a read-modify-write under an exclusive flock on FILE.lock,
// written atomically (temp file, fsync, rename, fsync dir). The cache is
// best-effort: an unreadable or unwritable cache is logged and ignored, never a
// reason to stop a triage.

package main

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/syzkaller/pkg/log"
)

var (
	flagResultCache = flag.String("result_cache", "", "probe-result cache shared across the hang-triage "+
		"jobs of one campaign item (JSON, see cache.go). Under -target_hang/-hang-ring a hang or panic "+
		"recorded there by any job is reused without re-running (or rebooting for) the probe; clean "+
		"results are recorded but never reused across jobs. Verified culprits are added to it for "+
		"the -hang-ring known-culprit fast path")
	flagKnownCulprits = flag.String("known_culprits", "", "with -hang-ring/-hang-known: an extra JSON file "+
		"of verified hang culprits ({\"culprits\": [...]} or a bare list, entries as in -result_cache)")
	flagJobID = flag.String("job_id", "", "name recorded with each -result_cache entry (default: the "+
		"checkpoint's directory name)")
)

const (
	outcomeHang        = "hang"
	outcomeClean       = "clean"
	outcomeCrashPrefix = "crash:"
	cacheVersion       = 1
)

type cacheEntry struct {
	Outcome   string  `json:"outcome"`
	HungIndex *int    `json:"hung_index,omitempty"`
	Boot      float64 `json:"boot,omitempty"`
	At        float64 `json:"at"`
	Job       string  `json:"job,omitempty"`
	CleanSeen int     `json:"clean_seen,omitempty"`
}

func (e *cacheEntry) positive() bool {
	return e != nil && (e.Outcome == outcomeHang || strings.HasPrefix(e.Outcome, outcomeCrashPrefix))
}

func crashSig(outcome string) string {
	sig := strings.TrimPrefix(outcome, outcomeCrashPrefix)
	if sig == "" {
		return "unknown"
	}
	return sig
}

// knownCulprit is a verified hang culprit. SlotHashes are the progHash of the
// ring slots it was minimized from, in ring order: a later ring that holds them
// as a subsequence holds the culprit. MergedHash is the progHash of the culprit
// itself when it is one program, which matches a ring slot that IS the culprit.
type knownCulprit struct {
	ID         string   `json:"id"`
	SlotHashes []string `json:"slot_hashes,omitempty"`
	MergedHash string   `json:"merged_hash,omitempty"`
	Program    string   `json:"program"`
	Format     string   `json:"format,omitempty"`
	Job        string   `json:"job,omitempty"`
	At         float64  `json:"at,omitempty"`
	// BenchCall is the syscall benched for this culprit (its last call), and
	// AsyncCalls its async calls, if any (see benchCall).
	BenchCall  string   `json:"bench_call,omitempty"`
	AsyncCalls []string `json:"async_calls,omitempty"`
}

type cacheData struct {
	Version  int                    `json:"version"`
	Probes   map[string]*cacheEntry `json:"probes"`
	Culprits []knownCulprit         `json:"culprits,omitempty"`
}

type probeCache struct {
	path string
	job  string
}

// activeCache is the cache for this run, or nil (every method is nil-safe):
// only hang searches use it.
func activeCache() *probeCache {
	if *flagResultCache == "" || !*flagTargetHang {
		return nil
	}
	return &probeCache{path: *flagResultCache, job: jobID()}
}

func jobID() string {
	if *flagJobID != "" {
		return *flagJobID
	}
	if *flagState != "" {
		return filepath.Base(filepath.Dir(*flagState))
	}
	return ""
}

func readCacheData(path string) *cacheData {
	d := &cacheData{Version: cacheVersion, Probes: map[string]*cacheEntry{}}
	data, err := os.ReadFile(path)
	if err != nil {
		return d
	}
	if err := json.Unmarshal(data, d); err != nil {
		log.Logf(0, "result cache %s is unreadable (%v); treating it as empty", path, err)
		return &cacheData{Version: cacheVersion, Probes: map[string]*cacheEntry{}}
	}
	if d.Probes == nil {
		d.Probes = map[string]*cacheEntry{}
	}
	return d
}

// update runs fn on the cache contents under the lock and writes the result.
func (c *probeCache) update(fn func(*cacheData)) {
	if c == nil {
		return
	}
	unlock, err := lockFile(c.path + ".lock")
	if err != nil {
		log.Logf(0, "result cache: cannot lock %s: %v (not recorded)", c.path, err)
		return
	}
	defer unlock()
	d := readCacheData(c.path)
	fn(d)
	if err := atomicWriteJSON(c.path, d); err != nil {
		log.Logf(0, "result cache: cannot write %s: %v", c.path, err)
	}
}

// positive returns the cached POSITIVE outcome for key, or nil. Clean outcomes
// are never returned: they are not trusted across jobs.
func (c *probeCache) positive(key string) *cacheEntry {
	if c == nil || key == "" {
		return nil
	}
	unlock, err := lockFile(c.path + ".lock")
	if err != nil {
		return nil
	}
	defer unlock()
	if e := readCacheData(c.path).Probes[key]; e.positive() {
		return e
	}
	return nil
}

// record files what a probe did. See the rules at the top of the file.
func (c *probeCache) record(key string, e cacheEntry) {
	if c == nil || key == "" {
		return
	}
	if e.At == 0 {
		e.At = gateNow()
	}
	if e.Boot == 0 {
		e.Boot = bootEpoch()
	}
	if e.Job == "" {
		e.Job = c.job
	}
	c.update(func(d *cacheData) {
		old := d.Probes[key]
		if old.positive() && !e.positive() {
			old.CleanSeen++
			return
		}
		d.Probes[key] = &e
	})
}

func (c *probeCache) addCulprit(k knownCulprit) {
	c.update(func(d *cacheData) {
		d.Culprits = slices.DeleteFunc(d.Culprits, func(o knownCulprit) bool { return o.ID == k.ID })
		d.Culprits = append(d.Culprits, k)
	})
}

// loadKnownCulprits reads the verified culprits from -result_cache and
// -known_culprits. Read-only and lock-free: a torn read is impossible (atomic
// rename) and a stale one only misses a culprit.
func loadKnownCulprits() []knownCulprit {
	var out []knownCulprit
	if *flagResultCache != "" {
		out = append(out, readCacheData(*flagResultCache).Culprits...)
	}
	if *flagKnownCulprits != "" {
		data, err := os.ReadFile(*flagKnownCulprits)
		if err == nil {
			var wrapped struct {
				Culprits []knownCulprit `json:"culprits"`
			}
			var bare []knownCulprit
			if json.Unmarshal(data, &wrapped) == nil && wrapped.Culprits != nil {
				out = append(out, wrapped.Culprits...)
			} else if json.Unmarshal(data, &bare) == nil {
				out = append(out, bare...)
			} else {
				log.Logf(0, "known culprits %s is unreadable; ignored", *flagKnownCulprits)
			}
		}
	}
	return out
}

// matchKnownCulprit returns the first known culprit present in a ring whose
// slots have the given progHash sequence: its slot hashes form a subsequence of
// the ring's, or its merged hash is one of the ring's slots. A culprit whose
// program file is gone cannot be benched and is skipped.
func matchKnownCulprit(known []knownCulprit, ring []string) *knownCulprit {
	for i := range known {
		k := &known[i]
		if k.Program == "" {
			continue
		}
		if _, err := os.Stat(k.Program); err != nil {
			continue
		}
		if len(k.SlotHashes) > 0 && isSubsequence(k.SlotHashes, ring) {
			return k
		}
		if k.MergedHash != "" && slices.Contains(ring, k.MergedHash) {
			return k
		}
	}
	return nil
}

func isSubsequence(sub, seq []string) bool {
	i := 0
	for _, s := range seq {
		if i < len(sub) && s == sub[i] {
			i++
		}
	}
	return i == len(sub)
}
