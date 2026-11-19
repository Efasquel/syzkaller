// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package rpcserver

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMarkExecutingNamesTheStartedProgram(t *testing.T) {
	dir := t.TempDir()
	rb, err := NewRingBuffer(dir, 4)
	if err != nil {
		t.Fatal(err)
	}
	// Two programs sent ahead, the first one started: the marker must name the
	// started one, not the newest slot.
	rb.WriteSync(7, []byte("a()\n"))
	rb.WriteSync(8, []byte("b()\n"))
	rb.MarkExecuting(7)
	got, err := os.ReadFile(filepath.Join(dir, ExecutingFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "id=7\n" {
		t.Fatalf("executing = %q, want id=7", got)
	}
	rb.MarkExecuting(8)
	got, _ = os.ReadFile(filepath.Join(dir, ExecutingFile))
	if string(got) != "id=8\n" {
		t.Fatalf("executing = %q, want id=8", got)
	}
}

func TestMarkExecutingOnDisabledRingIsANoop(t *testing.T) {
	var rb *RingBuffer
	rb.MarkExecuting(1)
}
