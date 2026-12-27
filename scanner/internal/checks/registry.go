// Package checks contains the generic security checks the engine runs after
// recon. Each check lives in its own file. The registry is a static, hand-
// maintained slice — no plugin runtime, no init() magic. Adding a check is
// a one-line edit to All().
package checks

import "github.com/swiftmade/spar/scanner/internal/scancore"

// All returns every generic check, in stable order. The engine respects the
// caller's --only / --skip filters; order here just controls deterministic
// event ordering in the report when concurrency=1.
func All() []scancore.Check {
	return []scancore.Check{
		&hstsCheck{},
		&httpsAvailable{},
		&mixedContent{},
		&cookieSecurity{},
		&subdomainTakeover{},
		&corsMisconfig{},
		&tlsWeakVersions{},
		&tlsCertExpiry{},
		&tlsCertTrust{},
		&tlsCertRevoked{},
		&leakedKeys{},
		&sourceMapsCheck{},
		checkCSP,
		checkXFO,
		checkXCTO,
		checkReferrerPolicy,
		checkPermissionsPolicy,
		checkCOOP,
		checkCOEP,
		checkCORP,
		checkGitConfig,
		checkEnvFile,
		&spfCheck{},
		&dmarcCheck{},
		&dnssecCheck{},
		&caaCheck{},
		&versionDisclosure{},
		backupFiles,
		&vcsExposed{},
		&robotsAnalysis{},
		&graphqlIntrospection{},
		&openAPIExposed{},
		&sentrySourceMaps{},
		// NB: framework debug-page / language-runtime exposure checks
		// (phpinfo, pprof, actuator, rails-info, laravel/django/symfony
		// debug) live in internal/apps/ now — they are stack-gated via
		// apps.PacksFor, so a WordPress site doesn't get probed for
		// Django/Rails surfaces.
	}
}

// OnServerError returns the checks from All() that can find a problem in a home
// page answering only server errors: Fastly, for one, answers a domain nobody
// has claimed with a 500.
func OnServerError() []scancore.Check {
	return []scancore.Check{&subdomainTakeover{}}
}
