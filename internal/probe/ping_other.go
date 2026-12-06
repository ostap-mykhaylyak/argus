//go:build !windows

package probe

import (
	"context"

	"argus/internal/proto"
)

func runPing(_ context.Context, _ Target, _ []string, _ Thresholds, rep *proto.Report) error {
	rep.Checks = append(rep.Checks, proto.Check{ID: "ping", Name: "Ping", State: proto.Unknown,
		Summary: "ping is available in the Windows console only"})
	return nil
}
