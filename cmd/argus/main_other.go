//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "argus: the console runs on Windows; on Linux install argus-agent")
	os.Exit(1)
}
