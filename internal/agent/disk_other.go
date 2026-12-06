//go:build !linux

package agent

import "errors"

type usage struct {
	total, used, avail uint64
	files, ffree       uint64
}

func diskUsage(string) (usage, error) { return usage{}, errors.New("disk usage needs Linux") }
