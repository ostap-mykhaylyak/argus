//go:build windows

package main

import (
	"testing"

	"golang.org/x/sys/windows"
)

var (
	pGetClipboardData = user32.NewProc("GetClipboardData")
)

func readClipboard(t *testing.T) string {
	t.Helper()
	if r, _, err := pOpenClipboard.Call(0); r == 0 {
		t.Fatalf("OpenClipboard: %v", err)
	}
	defer pCloseClipboard.Call()
	h, _, _ := pGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return ""
	}
	p, _, _ := pGlobalLock.Call(h)
	defer pGlobalUnlock.Call(h)
	return windows.UTF16PtrToString(fromLParam[uint16](p))
}

func TestCopyText(t *testing.T) {
	before := readClipboard(t)
	t.Cleanup(func() { _ = copyText(0, before) })
	const key = "b5cf254221e4e52d375f5c48eeaec80603f4d8268010a0fc1b4839d5d7d3e79b"
	if err := copyText(0, key); err != nil {
		t.Fatal(err)
	}
	if got := readClipboard(t); got != key {
		t.Fatalf("clipboard %q, want %q", got, key)
	}
}
