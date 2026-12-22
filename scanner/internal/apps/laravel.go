package apps

import (
	"strings"

	"github.com/swiftmade/spar/scanner/internal/scancore"
)

func laravelChecks() []scancore.Check {
	return []scancore.Check{
		checkLaravelDebug, // bogus-route probe, defined in exposure.go
		laravelTelescope,
		laravelHorizon,
	}
}

// laravelTelescope probes /telescope. Reaching it without auth gives full
// visibility into requests, queries, mail, jobs, and exceptions.
var laravelTelescope = scancore.PathProbe{
	CheckID:     "laravel.telescope",
	DisplayName: "Laravel Telescope exposed",
	Paths:       []string{"/telescope", "/telescope/requests"},
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		return strings.Contains(s, "<title>Telescope") ||
			strings.Contains(s, "id=\"telescope\"") ||
			strings.Contains(s, "telescope-app") ||
			(strings.Contains(s, "Telescope") && strings.Contains(s, "Laravel"))
	},
}

// laravelHorizon probes /horizon. Reaching it without auth shows job names,
// payloads, and worker state.
var laravelHorizon = scancore.PathProbe{
	CheckID:     "laravel.horizon",
	DisplayName: "Laravel Horizon exposed",
	Paths:       []string{"/horizon"},
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		return strings.Contains(s, "<title>Horizon") ||
			strings.Contains(s, "id=\"horizon\"") ||
			(strings.Contains(s, "Horizon") && strings.Contains(s, "Laravel"))
	},
}
