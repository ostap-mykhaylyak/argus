//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"argus/internal/monitor"
)

var logMu sync.Mutex

// logf appends a line to argus.log next to the settings; the file restarts
// when it passes 1 MiB.
func logf(format string, args ...any) {
	dir, err := monitor.Dir()
	if err != nil {
		return
	}
	logMu.Lock()
	defer logMu.Unlock()
	_ = os.MkdirAll(dir, 0o700)
	p := filepath.Join(dir, "argus.log")
	flag := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if fi, err := os.Stat(p); err == nil && fi.Size() > 1<<20 {
		flag |= os.O_TRUNC
		flag &^= os.O_APPEND
	}
	f, err := os.OpenFile(p, flag, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
}
