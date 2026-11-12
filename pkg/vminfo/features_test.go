// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vminfo

import (
	"testing"

	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/prog"
)

// The comparisons probe runs a program that never reaches an instrumented KEXT, so with
// Pishi comparison tracing it must not require comparisons, but it must still fail when
// the executor could not switch the device to comparison mode.
func TestKcovComparisonsProbe(t *testing.T) {
	testProg := &prog.Prog{Calls: []*prog.Call{{}}}
	success := func(comps []*flatrpc.Comparison) *queue.Result {
		return &queue.Result{
			Status: queue.Success,
			Info:   &flatrpc.ProgInfo{Calls: []*flatrpc.CallInfo{{Comps: comps}}},
		}
	}
	failure := &queue.Result{
		Status: queue.ExecFailure,
		Output: []byte("comparison tracing needs a Pishi kext built with cmplog support"),
	}
	someComps := []*flatrpc.Comparison{{Pc: 1, Op1: 2, Op2: 3}}

	tests := []struct {
		name        string
		device      string
		comparisons bool
		res         *queue.Result
		enabled     bool
	}{
		{"pishi comparisons, none probed", "/dev/pishi", true, success(nil), true},
		{"pishi comparisons, device refused", "/dev/pishi", true, failure, false},
		{"pishi without comparisons", "/dev/pishi", false, success(nil), false},
		{"no device", "", true, success(nil), false},
		{"no device, comparisons probed", "", false, success(someComps), true},
	}
	for _, test := range tests {
		ctx := &checkContext{cfg: &Config{KcovDevice: test.device, KcovComparisons: test.comparisons}}
		reason := ctx.featureSucceeded(flatrpc.FeatureComparisons, testProg, test.res)
		if enabled := reason == ""; enabled != test.enabled {
			t.Errorf("%v: enabled=%v (reason %q), want %v", test.name, enabled, reason, test.enabled)
		}
	}
}
