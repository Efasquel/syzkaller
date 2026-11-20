// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

//go:build windows

package main

// lockFile is a no-op where flock is unavailable; the tool only runs on Darwin
// and Linux hosts.
func lockFile(path string) (func(), error) {
	return func() {}, nil
}
