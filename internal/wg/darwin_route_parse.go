package wg

import "strings"

type darwinRouteGetEntry struct {
	Destination string
	Mask        string
	Interface   string
}

func parseDarwinRouteGet(routeGetOutput string) (darwinRouteGetEntry, bool) {
	var ent darwinRouteGetEntry
	for _, line := range strings.Split(routeGetOutput, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "destination:"):
			ent.Destination = strings.TrimSpace(strings.TrimPrefix(line, "destination:"))
		case strings.HasPrefix(line, "mask:"):
			ent.Mask = strings.TrimSpace(strings.TrimPrefix(line, "mask:"))
		case strings.HasPrefix(line, "interface:"):
			ent.Interface = strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		}
	}
	ok := ent.Destination != "" && ent.Mask != "" && ent.Interface != ""
	return ent, ok
}