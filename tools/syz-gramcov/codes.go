// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Names for the result codes a Darwin call comes back with.
//
// syz_IOConnectCallMethod stores the kern_return_t in errno (common_darwin.h),
// so the executor reports IOKit and Mach codes in the same field as BSD errnos.
// Naming them is what turns "error 0xe00002c2" into "the struct you described
// has the wrong size".

package main

import "fmt"

var ioReturnNames = map[uint32]string{
	0xe00002bc: "kIOReturnError",
	0xe00002bd: "kIOReturnNoMemory",
	0xe00002be: "kIOReturnNoResources",
	0xe00002bf: "kIOReturnIPCError",
	0xe00002c0: "kIOReturnNoDevice",
	0xe00002c1: "kIOReturnNotPrivileged",
	0xe00002c2: "kIOReturnBadArgument",
	0xe00002c3: "kIOReturnLockedRead",
	0xe00002c4: "kIOReturnLockedWrite",
	0xe00002c5: "kIOReturnExclusiveAccess",
	0xe00002c6: "kIOReturnBadMessageID",
	0xe00002c7: "kIOReturnUnsupported",
	0xe00002c8: "kIOReturnVMError",
	0xe00002c9: "kIOReturnInternalError",
	0xe00002ca: "kIOReturnIOError",
	0xe00002cc: "kIOReturnCannotLock",
	0xe00002cd: "kIOReturnNotOpen",
	0xe00002ce: "kIOReturnNotReadable",
	0xe00002cf: "kIOReturnNotWritable",
	0xe00002d0: "kIOReturnNotAligned",
	0xe00002d1: "kIOReturnBadMedia",
	0xe00002d2: "kIOReturnStillOpen",
	0xe00002d4: "kIOReturnDMAError",
	0xe00002d5: "kIOReturnBusy",
	0xe00002d6: "kIOReturnTimeout",
	0xe00002d7: "kIOReturnOffline",
	0xe00002d8: "kIOReturnNotReady",
	0xe00002d9: "kIOReturnNotAttached",
	0xe00002da: "kIOReturnNoChannels",
	0xe00002db: "kIOReturnNoSpace",
	0xe00002dd: "kIOReturnPortExists",
	0xe00002de: "kIOReturnCannotWire",
	0xe00002df: "kIOReturnNoInterrupt",
	0xe00002e0: "kIOReturnNoFrames",
	0xe00002e1: "kIOReturnMessageTooLarge",
	0xe00002e2: "kIOReturnNotPermitted",
	0xe00002e3: "kIOReturnNoPower",
	0xe00002e4: "kIOReturnNoMedia",
	0xe00002e5: "kIOReturnUnformattedMedia",
	0xe00002e6: "kIOReturnUnsupportedMode",
	0xe00002e7: "kIOReturnUnderrun",
	0xe00002e8: "kIOReturnOverrun",
	0xe00002e9: "kIOReturnDeviceError",
	0xe00002ea: "kIOReturnNoCompletion",
	0xe00002eb: "kIOReturnAborted",
	0xe00002ec: "kIOReturnNoBandwidth",
	0xe00002ed: "kIOReturnNotResponding",
	0xe00002ee: "kIOReturnIsoTooOld",
	0xe00002ef: "kIOReturnIsoTooNew",
	0xe00002f0: "kIOReturnNotFound",
	0xe0000001: "kIOReturnInvalid",
	// Mach IPC: the connection handle is dead or was never produced, typically
	// because syz_IOServiceOpen failed and the call used a garbage port.
	0x10000003: "MACH_SEND_INVALID_DEST",
	0x10000007: "MACH_SEND_INVALID_RIGHT",
	0x1000000c: "MACH_SEND_INVALID_TYPE",
	0x10004003: "MACH_RCV_TIMED_OUT",
	0xfffffed1: "MIG_BAD_ID",
	0xfffffed0: "MIG_BAD_ARGUMENTS",
	0xfffffecd: "MIG_SERVER_DIED",
}

// Darwin BSD errnos (they differ from Linux above 34).
var errnoNames = map[int32]string{
	1:   "EPERM",
	2:   "ENOENT",
	5:   "EIO",
	6:   "ENXIO",
	9:   "EBADF",
	12:  "ENOMEM",
	13:  "EACCES",
	14:  "EFAULT",
	16:  "EBUSY",
	17:  "EEXIST",
	19:  "ENODEV",
	22:  "EINVAL",
	25:  "ENOTTY",
	28:  "ENOSPC",
	34:  "ERANGE",
	35:  "EAGAIN",
	45:  "ENOTSUP",
	60:  "ETIMEDOUT",
	78:  "ENOSYS",
	102: "EOPNOTSUPP",
}

func codeHex(code int32) string {
	return fmt.Sprintf("0x%x", uint32(code))
}

// codeName returns a symbolic name for a result code, or "" if unknown. Small
// positive values are ambiguous (a BSD errno or a kern_return_t such as
// KERN_INVALID_ARGUMENT=4), so they are named as errnos only.
func codeName(code int32) string {
	if name, ok := ioReturnNames[uint32(code)]; ok {
		return name
	}
	return errnoNames[code]
}
