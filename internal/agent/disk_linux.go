//go:build linux

package agent

import "golang.org/x/sys/unix"

type usage struct {
	total, used, avail uint64
	files, ffree       uint64
}

func diskUsage(path string) (usage, error) {
	var s unix.Statfs_t
	if err := unix.Statfs(path, &s); err != nil {
		return usage{}, err
	}
	bs := uint64(s.Bsize)
	return usage{
		total: s.Blocks * bs,
		used:  (s.Blocks - s.Bfree) * bs,
		avail: s.Bavail * bs,
		files: s.Files,
		ffree: s.Ffree,
	}, nil
}
