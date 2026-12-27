# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users
Small software teams and agencies without a dedicated security person: a CTO or lead developer who opens spar occasionally. Realistic size: 10 projects, 30 repositories, 5 servers. Enterprises later, as paying customers.

## Product Purpose
Commercial security platforms are free for hobby use, "but that's rarely enough"; good free tools exist, "but they don't speak to each other". "Security shouldn't be expensive." spar runs the free tools, deduplicates what they find and gives one list of what to fix. (Quotes: the founder's first message, 2026-12-22.)

## Positioning
Groups findings from repositories, domains and servers by the fix that clears them, across every asset. Never one pull request per finding.

## Operating Context
Self-hosted: one Docker container with SQLite. Repository scans run in the user's own GitHub Actions and spar downloads the results. Domains are checked from outside after a DNS record proves ownership. Servers run spar's Server Agent (the program is spar-agent; never just "agent", which reads as an AI agent), which connects out once a day.

## Capabilities and Constraints
- Runs trivy, opengrep and gitleaks; matches dependencies against OSV daily; ranks with CISA KEV and EPSS; own checks for domains and servers; comments on pull requests; Slack-compatible alerts.
- Lists every package per repository with its license (lockfile, else deps.dev), flags AGPL- and GPL-like licenses as issues, and exports CycloneDX 1.6 SBOMs per repository or project. Server packages are not in it.
- Keeps an SBOM per GitHub release, made by running its workflow on the release's tag. Pre-releases are left out, and tags from before the workflow was added cannot be scanned.
- Vulnerabilities can be marked as not affecting a repository, with a reason, and exported as a CycloneDX 1.6 VEX.
- Ignoring can reach further than one issue: later vulnerabilities in the same package, or a rule in a file or repository, for good or for a while. What gets exploited in the wild comes back anyway.
- Each project says which licenses are a problem: how people get the software, plus its own allowed and not allowed licenses. A repository in several projects follows the strictest.
- Every decision says what happened and can be undone. Marking fixed takes an optional note on how, shown again if a scan disagrees.
- Issues can be ticked and ignored, marked fixed or reopened together. Marked fixed is checked by the next scan, which reopens what it still finds. A leaked secret that is gone from the code stays open, and says so, until someone marks it fixed: it works until it is rotated, which no scan can check. So does one that is only in git history, which only the weekly scan looks through; when it could not, the repository's page says so. Copies a prompt for the user's own AI coding agent.
- Puts issues aside by itself, in a tab of their own, each with its reason: packages only used in development, code in tests, low or medium vulnerabilities with under 0.1% chance of exploitation (EPSS), and server packages without a released fix. Also keys only ever found in tests, and generic-looking ones only in documentation. Never other leaked secrets, malware or anything exploited in the wild. One click moves an issue back for good.
- An issue opens beside the list: what it means, whether it affects you, where your code imports the package or what brings it in (JavaScript, TypeScript, Python, Go), and how to fix it.
- With a Claude key, explains each vulnerability in plain words, once, from the public advisory alone; no code is sent. Without one, it says so and shows the advisory.
- Pentests, on demand, of verified domains. The first one downloads nuclei (a pinned, checksum-verified release; not in the image, because it contains a GPL library) and its templates. It runs the templates that only read (about 7,400), 25 requests a second, with progress and a Stop button. A report per test, also as a PDF. Medium and above become issues; only a complete later pentest closes them. No login, no form submissions, no password guessing.
- An open source licenses page, from a list made when the image is built (`scripts/open-source.mjs`). The build fails on a license that is not on its allowed list.
- Not built yet: fix pull requests written by Claude with the user's own key.
- Money: free to self-host; enterprises will pay for extras (single sign-on, audit logs). Core Apache-2.0 (LICENSE).

## Brand Commitments
- Name: spar, lowercase in text. Mark: a lime boxing glove, an uppercut seen from the palm side.
- Landing page: the boxing metaphor carries it, with real boxing objects (stopwatch, ring, gloves). The headline is "Security shouldn't be expensive". (Founder, 2026-12-23.)
- Voice: blunt and plain. No AI-sounding copy (Wikipedia's Signs of AI writing): no "not X but Y", no triads, no staccato punchlines.
- Colour must not hurt to look at: a page drenched in the app's lime was rejected.

## Evidence on Hand
Demo data (apps/server/scripts/demo-data.mjs): 163 open issues, 34 auto-ignored, 11 urgent fixes. Real app screenshots. No customers, testimonials or benchmarks; never invent them.

## Product Principles
- Say what needs doing, and stay quiet otherwise.
- Better defaults over configuration.
- What a small team needs to be secure is never the paid part.
