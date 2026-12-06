//go:build windows

package main

import (
	"fmt"
	"strings"

	"argus/internal/monitor"
	"argus/internal/proto"
)

// describe turns one poll's confirmed changes into a notification.
func describe(h monitor.Host, events []monitor.Event) (title, body string, level uint32) {
	var hostEv *monitor.Event
	var problems, recoveries []monitor.Event
	worst := proto.OK
	for i := range events {
		e := events[i]
		if e.Key == monitor.HostKey {
			hostEv = &events[i]
			continue
		}
		if e.To == proto.OK {
			recoveries = append(recoveries, e)
		} else {
			problems = append(problems, e)
			if e.To.Worse(worst) {
				worst = e.To
			}
		}
	}

	var lines []string
	add := func(e monitor.Event) {
		lines = append(lines, fmt.Sprintf("%s · %s: %s", strings.ToUpper(stateLabel(e.To)), e.Name, e.Summary))
	}

	switch {
	case hostEv != nil && hostEv.To != proto.OK:
		return h.Name + " is unreachable", hostEv.Summary, niifError
	case len(problems) == 1:
		title = fmt.Sprintf("%s: %s %s", h.Name, problems[0].Name, strings.ToLower(stateLabel(problems[0].To)))
	case len(problems) > 1:
		title = fmt.Sprintf("%s: %d problems", h.Name, len(problems))
	case hostEv != nil:
		title = h.Name + " is reachable again"
	case len(recoveries) == 1:
		title = fmt.Sprintf("%s: %s recovered", h.Name, recoveries[0].Name)
	default:
		title = fmt.Sprintf("%s: %d checks recovered", h.Name, len(recoveries))
	}
	for _, e := range problems {
		add(e)
	}
	for _, e := range recoveries {
		add(e)
	}
	if len(lines) > 4 {
		n := len(lines) - 3
		lines = append(lines[:3], fmt.Sprintf("and %d more", n))
	}
	body = strings.Join(lines, "\n")
	if body == "" {
		body = "All checks are OK."
	}
	switch worst {
	case proto.Critical:
		level = niifError
	case proto.Warning, proto.Unknown:
		level = niifWarning
	default:
		level = niifInfo
	}
	return title, body, level
}
