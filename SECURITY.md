# Security

## Report a vulnerability

Please report it privately, through GitHub: **[report a vulnerability](https://github.com/swiftmade/spar/security/advisories/new)**.
Only the maintainers can see it. Don't open a public issue or pull request for it.

Use the same form for [spar-action](https://github.com/swiftmade/spar-action), the scan that runs in GitHub
Actions, and [spar-agent](https://github.com/swiftmade/spar-agent), the program that runs on servers.

It helps to include:

- the version of spar, or the commit
- what someone could do with it, and what access they need first
- the steps to reproduce it

Leave out real keys, tokens and other people's data. Test on a spar you run yourself, never on someone else's.

We'll answer in the report, tell you whether we can confirm it, and publish an advisory together with the fix.
We'll credit you there, unless you'd rather not be named.

## Supported versions

spar is in beta. Fixes go into the newest release only, so [update](https://spar.swiftmade.dev/docs#update)
before you report.

## What we most want to know about

- getting into spar without logging in
- reading the GitHub App key, the Claude key or other stored secrets
- making spar run commands, or reach addresses it shouldn't, through a scan result, a repository, a domain or a
  server's report
- getting around the proof that a domain is yours
- anything in spar-action or spar-agent that gives access to a repository or a server

Problems in the scanners spar runs (trivy, opengrep, gitleaks, nuclei) belong with those projects, unless the way
spar uses them causes the problem.
