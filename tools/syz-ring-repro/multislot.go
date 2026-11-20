// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// The multi-slot program file: several programs that must run one after another
// as SEPARATE programs in one executor session (sequence.go), written as one
// file. Used for a ring-hang culprit that does not fit, or does not hang, as a
// single merged program (ringhang.go), and for hang.syz when a probe of several
// programs hung.
//
// Format:
//
//	# syz-ring-repro multi-slot program: 2 programs. ...free text...
//	#slot id=12 slot_0003.syz
//	<program 1, as Serialize writes it>
//	#slot id=15 slot_0006.syz
//	<program 2>
//
// Every line that is not a program call starts with '#', which syzkaller's
// parser reads as a comment. So the file ALSO deserializes as one program, the
// sections concatenated -- enough to name the syscalls it uses (-emit-json,
// culprit_sequence) but NOT a reproducer: merged, the programs share one process
// and their connections outlive the program boundaries the bug may depend on.
// replay.go's ring.syz is the precedent. A file without "#slot" lines is a plain
// single program. A one-program probe is always written plain.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/google/syzkaller/prog"
)

const multiSlotMarker = "#slot "

// renderItems writes a probe's programs: plain for one, multi-slot for several.
func renderItems(items []seqItem) []byte {
	switch len(items) {
	case 0:
		return nil
	case 1:
		return items[0].p.Serialize()
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "# syz-ring-repro multi-slot program: %d programs. Run each %q section as its "+
		"own program, in order, in ONE executor session.\n# Read as one program the sections "+
		"concatenate, which names their syscalls but does not reproduce.\n", len(items), "#slot")
	for i, it := range items {
		name := it.name
		if name == "" {
			name = fmt.Sprintf("program %d", i)
		}
		fmt.Fprintf(&buf, "%s%s\n", multiSlotMarker, name)
		buf.Write(it.p.Serialize())
	}
	return buf.Bytes()
}

// parseMultiSlot splits a multi-slot file back into its programs and their
// names. A file with no "#slot" line is returned as one unnamed program.
func parseMultiSlot(target *prog.Target, data []byte) ([]seqItem, error) {
	var items []seqItem
	var name string
	var body []string
	started := false
	flush := func() error {
		if !started {
			return nil
		}
		p, err := target.Deserialize([]byte(strings.Join(body, "\n")), prog.NonStrict)
		if err != nil {
			return fmt.Errorf("section %q: %w", name, err)
		}
		items = append(items, seqItem{unit: len(items), name: name, p: p})
		return nil
	}
	if !bytes.Contains(data, []byte("\n"+multiSlotMarker)) && !bytes.HasPrefix(data, []byte(multiSlotMarker)) {
		p, err := target.Deserialize(data, prog.NonStrict)
		if err != nil {
			return nil, err
		}
		return []seqItem{{p: p}}, nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, multiSlotMarker) {
			if err := flush(); err != nil {
				return nil, err
			}
			name, body, started = strings.TrimPrefix(line, multiSlotMarker), nil, true
			continue
		}
		if started {
			body = append(body, line)
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return items, nil
}

// probeKey is the result-cache key of a probe (cache.go): the sha256 of the
// serialized program for a one-program probe, and for several, the sha256 of
// the ordered list of their progHash -- content-addressed, so the same programs
// in the same order are the same probe in any job.
func probeKey(progs []*prog.Prog) string {
	switch len(progs) {
	case 0:
		return ""
	case 1:
		sum := sha256.Sum256(progs[0].Serialize())
		return hex.EncodeToString(sum[:])
	}
	hashes := make([]string, len(progs))
	for i, p := range progs {
		hashes[i] = progHash(p)
	}
	return seqKey(hashes)
}

// seqKey hashes an ordered list of program hashes.
func seqKey(hashes []string) string {
	sum := sha256.Sum256([]byte(strings.Join(hashes, "\n")))
	return hex.EncodeToString(sum[:])
}

// concatItems merges the programs into one (calls appended in order; Serialize
// renumbers resources), for naming syscalls or a merged-program probe.
func concatItems(target *prog.Target, items []seqItem) *prog.Prog {
	merged := &prog.Prog{Target: target}
	for _, it := range items {
		merged.Calls = append(merged.Calls, it.p.Clone().Calls...)
	}
	return merged
}
