package apps

import (
	"regexp"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// This file collects the "response is the leak" exposure checks. Each is
// stack-gated via apps.PacksFor — a WordPress site won't get probed for
// Django / Rails / Spring surfaces because those packs only run when the
// matching technology is detected by recon.
//
// Several of these share a single bogus-route probe path so the http client
// cache serves all of them with one fetch.
const bogusDebugProbePath = "/__spar-bogus-probe-route"

// ---- phpinfo --------------------------------------------------------------

// phpinfoExposed probes the file names developers leave behind after
// debugging PHP installs.
var phpinfoExposed = scancore.PathProbe{
	CheckID:     "exposure.phpinfo",
	DisplayName: "Public phpinfo() page",
	Paths:       []string{"/info.php", "/phpinfo.php", "/php-info.php", "/test.php", "/_phpinfo.php"},
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		if !strings.Contains(s, "phpinfo()") {
			return false
		}
		// Require a second phpinfo-specific marker.
		return strings.Contains(s, "PHP Version") ||
			strings.Contains(s, "phpinfo</h1>") ||
			strings.Contains(s, "Configuration File (php.ini) Path") ||
			strings.Contains(s, "_SERVER[\"")
	},
}

// ---- Go pprof -------------------------------------------------------------

// pprofExposed probes /debug/pprof/. The default index page is distinctive.
var pprofExposed = scancore.PathProbe{
	CheckID:     "exposure.pprof",
	DisplayName: "Public Go pprof endpoint",
	Paths:       []string{"/debug/pprof/"},
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		return strings.Contains(s, "Types of profiles available") ||
			(strings.Contains(s, "allocs") && strings.Contains(s, "goroutine") &&
				strings.Contains(s, "heap") && strings.Contains(s, "profile?seconds="))
	},
	Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
		ev["BodyPreview"] = previewBody(hits[0].Body, 240)
	},
}

// ---- Spring actuator -----------------------------------------------------

// actuatorExposed probes the default Spring Boot actuator endpoints. The
// matcher uses content-type for /actuator/heapdump (binary) and JSON-shape
// detection for the rest.
var actuatorExposed = scancore.PathProbe{
	CheckID:     "exposure.actuator",
	DisplayName: "Spring actuator endpoints exposed",
	Paths: []string{
		"/actuator",
		"/actuator/env",
		"/actuator/heapdump",
		"/actuator/info",
		"/actuator/configprops",
		"/actuator/loggers",
		"/actuator/mappings",
	},
	CollectAll: true,
	Matcher: func(body []byte, ct string) bool {
		s := bodyHead(body)
		// Heapdump: binary octet-stream, magic prefix "JAVA PROFILE".
		if strings.Contains(ct, "octet-stream") || strings.HasPrefix(s, "JAVA PROFILE") {
			return true
		}
		// JSON endpoints reliably carry one of these structural keys.
		hasLinks := strings.Contains(s, `"_links"`) &&
			(strings.Contains(s, `"actuator"`) || strings.Contains(s, `"href"`))
		hasEnv := strings.Contains(s, `"propertySources"`) || strings.Contains(s, `"activeProfiles"`)
		hasInfo := strings.Contains(s, `"build"`) && strings.Contains(s, `"version"`)
		hasConfigProps := strings.Contains(s, `"contexts"`) && strings.Contains(s, `"beans"`)
		hasMappings := strings.Contains(s, `"dispatcherServlets"`) || strings.Contains(s, `"handler"`)
		hasLoggers := strings.Contains(s, `"loggers"`) && strings.Contains(s, `"effectiveLevel"`)
		return hasLinks || hasEnv || hasInfo || hasConfigProps || hasMappings || hasLoggers
	},
	Extract: probeHitsWithBodyPreview(240),
}

// ---- Rails /rails/info ----------------------------------------------------

var railsInfoExposed = scancore.PathProbe{
	CheckID:     "exposure.rails-info",
	DisplayName: "Rails info routes exposed",
	Paths:       []string{"/rails/info/properties"},
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		if !strings.Contains(s, "Rails version") {
			return false
		}
		return strings.Contains(s, "Ruby version") ||
			strings.Contains(s, "Environment") ||
			strings.Contains(s, "Database adapter")
	},
	Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
		ev["BodyPreview"] = previewBody(hits[0].Body, 240)
	},
}

// ---- Framework debug pages on a bogus route ------------------------------
//
// Three checks (Laravel / Django / Symfony) all probe the same fixed bogus
// path so the http cache serves one fetch across all matchers. Each
// PathProbe instance has its own matcher; the cache means the actual HTTP
// request is made at most once per scan.

var checkLaravelDebug = scancore.PathProbe{
	CheckID:     "exposure.laravel-debug",
	DisplayName: "Laravel debug page exposed",
	Paths:       []string{bogusDebugProbePath},
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		if strings.Contains(s, "ignition.js") ||
			strings.Contains(s, "spatie/ignition") ||
			strings.Contains(s, `class="ignition`) {
			return true
		}
		return strings.Contains(s, "Whoops, looks like something went wrong") ||
			strings.Contains(s, "<title>Whoops!")
	},
	Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
		s := bodyHead(hits[0].Body)
		ev["BodyPreview"] = previewBody(hits[0].Body, 240)
		if strings.Contains(s, "ignition.js") || strings.Contains(s, "spatie/ignition") {
			ev["Framework"] = "Laravel (Ignition)"
			if m := reIgnitionLaravelVersion.FindStringSubmatch(s); len(m) > 1 {
				ev["LaravelVersion"] = m[1]
			}
		} else {
			ev["Framework"] = "Laravel/PHP (Whoops)"
		}
	},
}

var checkDjangoDebug = scancore.PathProbe{
	CheckID:     "exposure.django-debug",
	DisplayName: "Django debug page exposed",
	Paths:       []string{bogusDebugProbePath},
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		if strings.Contains(s, "You're seeing this error because you have") &&
			strings.Contains(s, "DEBUG") {
			return true
		}
		if strings.Contains(s, "Page not found (404)") &&
			strings.Contains(s, "Using the URLconf defined in") {
			return true
		}
		return strings.Contains(s, "DisallowedHost at") ||
			strings.Contains(s, "<title>NoReverseMatch at")
	},
	Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
		ev["BodyPreview"] = previewBody(hits[0].Body, 240)
		ev["Framework"] = "Django"
	},
}

var checkSymfonyDebug = scancore.PathProbe{
	CheckID:     "exposure.symfony-debug",
	DisplayName: "Symfony debug page exposed",
	Paths:       []string{bogusDebugProbePath},
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		hasMarker := strings.Contains(s, "Symfony Exception") ||
			strings.Contains(s, "An Exception Occurred:")
		return hasMarker &&
			(strings.Contains(s, "/_profiler/") || strings.Contains(s, "symfony.com"))
	},
	Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
		ev["BodyPreview"] = previewBody(hits[0].Body, 240)
		ev["Framework"] = "Symfony"
	},
}

var reIgnitionLaravelVersion = regexp.MustCompile(`(?i)"laravel"\s*:\s*"([^"]+)"`)
