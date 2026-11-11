// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
)

func result(calls ...*flatrpc.CallInfo) *queue.Result {
	return &queue.Result{Status: queue.Success, Info: &flatrpc.ProgInfo{Calls: calls}}
}

func executed(errno int32, pcs ...uint64) *flatrpc.CallInfo {
	return &flatrpc.CallInfo{
		Flags: flatrpc.CallFlagExecuted | flatrpc.CallFlagFinished,
		Error: errno,
		Cover: pcs,
	}
}

func TestStatsUniqueAndErrors(t *testing.T) {
	s := NewStats()
	s.Seed([]string{"open", "method$0", "method$1", "never"})
	badArg := int32(-0x1ffffd3e) // 0xe00002c2
	fresh := s.Record([]string{"open", "method$0"}, result(executed(0, 1, 2), executed(badArg, 2, 3)))
	if want := []uint64{1, 2, 3}; !reflect.DeepEqual(fresh, want) {
		t.Fatalf("fresh = %v, want %v", fresh, want)
	}
	if fresh := s.Record([]string{"open", "method$1"}, result(executed(0, 1), executed(0, 4))); !reflect.DeepEqual(fresh, []uint64{4}) {
		t.Fatalf("fresh = %v, want [4]", fresh)
	}
	// A call that never ran still gets the program's count but not executed.
	s.Record([]string{"open", "method$1"}, result(executed(0, 1), &flatrpc.CallInfo{}))
	// A crashed execution counts as failed and touches no call.
	s.Record([]string{"open"}, &queue.Result{Status: queue.Crashed})

	rep := s.Report()
	if rep.Execs != 4 || rep.Failed != 1 || rep.PCs != 4 {
		t.Fatalf("execs=%v failed=%v pcs=%v", rep.Execs, rep.Failed, rep.PCs)
	}
	calls := make(map[string]CallReport)
	for _, c := range rep.Calls {
		calls[c.Name] = c
	}
	if c := calls["never"]; c.Execs != 0 {
		t.Errorf("never: %+v", c)
	}
	// open covers 1,2; method$0 covers 2,3: 1 and 3 are unique, 2 is shared.
	if c := calls["open"]; c.Unique != 1 || c.PCs != 2 || c.OK != 1 {
		t.Errorf("open: %+v", c)
	}
	m0 := calls["method$0"]
	if m0.Unique != 1 || m0.OK != 0 || len(m0.Errors) != 1 ||
		m0.Errors[0].Name != "kIOReturnBadArgument" || m0.Errors[0].Hex != "0xe00002c2" {
		t.Errorf("method$0: %+v", m0)
	}
	if c := calls["method$1"]; c.Execs != 2 || c.Executed != 1 || c.Unique != 1 {
		t.Errorf("method$1: %+v", c)
	}
}

func TestCodeName(t *testing.T) {
	for code, want := range map[int32]string{
		22:          "EINVAL",
		0x10000003:  "MACH_SEND_INVALID_DEST",
		-0x1ffffd39: "kIOReturnUnsupported", // 0xe00002c7
		12345:       "",
	} {
		if got := codeName(code); got != want {
			t.Errorf("codeName(%#x) = %q, want %q", uint32(code), got, want)
		}
	}
}

func TestSortFuncs(t *testing.T) {
	funcs := []FuncCover{
		{Name: "full", PCs: 3, Covered: 3},
		{Name: "small_none", PCs: 2},
		{Name: "big_none", PCs: 9},
		{Name: "partial", PCs: 10, Covered: 4},
	}
	sortFuncs(funcs)
	var got []string
	for _, f := range funcs {
		got = append(got, f.Name)
	}
	if want := []string{"partial", "big_none", "small_none", "full"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
}

const testCall = "syz_IOConnectCallMethod$Test_%v(port io_connect_t, selector const[%v], " +
	"input ptr[in, array[int64]], inputCnt len[input], inputStruct buffer[in], inputStructCnt len[inputStruct], " +
	"output ptr[in, array[int64]], outputCnt ptr[inout, len[output, int32]], outputStruct buffer[out], " +
	"outputStructCnt ptr[inout, len[outputStruct, int64]])\n"

// checkTree builds a sys/darwin with the stock iokit descriptions plus the
// given extra file, so the tests exercise the real compiler.
func checkTree(t *testing.T, extra, extraConst string) string {
	dir := t.TempDir()
	sys := filepath.Join(dir, "sys", "darwin")
	if err := os.MkdirAll(sys, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"iokit.txt", "iokit.txt.const"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "sys", "darwin", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sys, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, data string) {
		if data != "" {
			if err := os.WriteFile(filepath.Join(sys, name), []byte(data), 0644); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("test.txt", extra)
	write("test.txt.const", extraConst)
	return dir
}

func writeConfig(t *testing.T, enable ...string) string {
	file := filepath.Join(t.TempDir(), "mgr.cfg")
	data := "{\n# comment lines are allowed, as in syz-manager\n\"target\": \"darwin/arm64\",\n" +
		"\"enable_syscalls\": [\"" + strings.Join(enable, "\", \"") + "\"]\n}\n"
	if err := os.WriteFile(file, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestCheck(t *testing.T) {
	desc := strings.ReplaceAll(testCall, "%v", "0") + // const[0], name $Test_0
		strings.NewReplacer("%v", "1").Replace(strings.Replace(testCall, "const[%v]", "const[SEL_ARM]", 1)) +
		strings.NewReplacer("%v", "2").Replace(strings.Replace(testCall, "const[%v]", "const[SEL_AMD]", 1))
	consts := "arches = amd64, arm64\nSEL_ARM = 1\nSEL_AMD = amd64:2\n"
	dir := checkTree(t, desc, consts)

	t.Run("ok", func(t *testing.T) {
		res, err := runCheck(dir, "darwin", "arm64", writeConfig(t, "syz_IOServiceOpen", "syz_IOConnectCallMethod$Test_*"))
		if err != nil {
			t.Fatal(err)
		}
		if !res.OK || len(res.Errors) != 0 {
			t.Fatalf("not ok: %+v", res)
		}
		// $Test_2 only has an amd64 selector, so arm64 drops it.
		if !reflect.DeepEqual(res.Unsupported, []string{"syz_IOConnectCallMethod$Test_2"}) {
			t.Errorf("unsupported = %v", res.Unsupported)
		}
		if res.Enabled != 3 {
			t.Errorf("enabled = %v, want 3 (open, $Test_0, $Test_1)", res.Enabled)
		}
		if len(res.MissingConsts) != 1 {
			t.Errorf("missing consts = %v", res.MissingConsts)
		}
	})
	t.Run("unmatched", func(t *testing.T) {
		res, err := runCheck(dir, "darwin", "arm64", writeConfig(t, "syz_IOConnectCallMethod$Gone_*"))
		if err != nil {
			t.Fatal(err)
		}
		if res.OK || !reflect.DeepEqual(res.UnmatchedPatterns, []string{"syz_IOConnectCallMethod$Gone_*"}) {
			t.Errorf("res = %+v", res)
		}
	})
	t.Run("unmatched-disabled", func(t *testing.T) {
		cfg := writeConfig(t, "syz_IOConnectCallMethod$Test_*")
		data, _ := os.ReadFile(cfg)
		data = []byte(strings.Replace(string(data), "\"enable_syscalls\"",
			"\"disable_syscalls\": [\"syz_IOConnectCallMethod$Test_0\", \"syz_IOConnectCallMethod$Renamed_3\"],\n"+
				"\"enable_syscalls\"", 1))
		if err := os.WriteFile(cfg, data, 0644); err != nil {
			t.Fatal(err)
		}
		res, err := runCheck(dir, "darwin", "arm64", cfg)
		if err != nil {
			t.Fatal(err)
		}
		if res.OK || !reflect.DeepEqual(res.UnmatchedDisabled, []string{"syz_IOConnectCallMethod$Renamed_3"}) {
			t.Errorf("res = %+v", res)
		}
		if res.Enabled != 1 {
			t.Errorf("enabled = %v, want 1 ($Test_1; $Test_0 disabled, $Test_2 unsupported)", res.Enabled)
		}
	})
	t.Run("syntax", func(t *testing.T) {
		res, err := runCheck(checkTree(t, desc+"syz_broken(a int32\n", consts), "darwin", "arm64", "")
		if err != nil {
			t.Fatal(err)
		}
		if res.OK || len(res.Errors) == 0 || !strings.Contains(res.Errors[0], "test.txt:") {
			t.Errorf("res = %+v", res)
		}
	})
	t.Run("no-arch-const", func(t *testing.T) {
		res, err := runCheck(checkTree(t, desc+strings.NewReplacer("%v", "3").Replace(
			strings.Replace(testCall, "const[%v]", "const[SEL_NONE]", 1)), consts), "darwin", "arm64", "")
		if err != nil {
			t.Fatal(err)
		}
		if res.OK || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "SEL_NONE is defined for none") {
			t.Errorf("res = %+v", res)
		}
	})
}
