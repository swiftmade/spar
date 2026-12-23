# spar

Self-hosted security scanning and fixes for GitHub repositories. spar connects free, open-source
scanners (trivy, opengrep, gitleaks) to your repositories through GitHub Actions, collects the results
in one place, and (in later releases) writes grouped fix PRs with your own Claude API key.

spar never clones your code. Scans run in your repositories' GitHub Actions, through
[swiftmade/spar-action](https://github.com/swiftmade/spar-action), which leaves the results as a workflow
artifact. spar collects them through the GitHub API, so nothing in CI needs to reach your spar server: it
works behind a VPN too.

> Status: milestone 2. spar sets up each repository with one PR, then scans on every push to the default
> branch, weekly overnight and on demand, and shows the findings: vulnerable dependencies (trivy),
> infrastructure misconfigurations (trivy), risky code patterns (opengrep) and leaked secrets (gitleaks),
> deduplicated and ranked by real-world exploitation (CISA KEV, FIRST EPSS).

## Deploy

spar is one Docker image configured with environment variables, with its data in SQLite under `/data`.
It runs anywhere that runs a container with a persistent volume: a VPS with Docker Compose, Railway,
Render, Fly, Kubernetes or ECS.

| Variable | Required | |
|---|---|---|
| `SPAR_URL` | yes | The URL people and GitHub use to reach spar, e.g. `https://spar.acme.com`. Used for the GitHub App's webhook and redirect URLs. |
| `SPAR_SECRET_KEY` | yes | At least 32 characters (`openssl rand -hex 32`). Encrypts the GitHub App key and the Claude key in the database. Changing it makes them unreadable. |
| `SPAR_SETUP_TOKEN` | for first run | At least 16 characters (`openssl rand -hex 16`). Needed once, to create the admin account, so nobody else can claim a fresh instance. |
| `DATABASE_PATH` | no | Default `/data/spar.db`. Mount a persistent volume at `/data`. |
| `PORT` | no | Default `3000`. |
| `SPAR_POLL_INTERVAL_SECONDS` | no | Default `300`. How often spar checks GitHub for finished scans and changes when it cannot receive webhooks. With webhooks it checks at most hourly, as a safety net. Checks are conditional requests: when nothing changed, GitHub answers "not modified", which does not count against the API rate limit. |
| `SPAR_TIMEZONE` | no | Default `UTC`. Your team's time zone (e.g. `Europe/Amsterdam`). Weekly scans run overnight there, Monday 01:00–05:00, spread across repositories, so findings are fresh at the start of the week. GitHub runs schedules in UTC, so across a daylight-saving change the scan moves by an hour. Set it before connecting GitHub: the time is written into each repository's setup PR. |
| `SPAR_VULNERABILITY_INTEL` | no | `on` (default) or `off`. spar ranks vulnerabilities with CISA's Known Exploited Vulnerabilities list and FIRST's EPSS scores, fetched daily from the internet. It also sends the names and versions of your packages to [OSV](https://osv.dev) for advisories and to [deps.dev](https://deps.dev) for licenses their lockfile does not state. `off` contacts none of them: vulnerabilities are ranked by severity only, and licenses come from lockfiles only. |
| `SPAR_WEBHOOKS` | no | `on` or `off`. By default spar guesses from `SPAR_URL`: localhost, private IPs and names like `*.internal` get no webhook, and spar polls instead. |
| `SPAR_ACTION_REF` | no | Default `swiftmade/spar-action@v1`. The action the setup PR's workflow calls. |

With Docker Compose:

```sh
cp .env.example .env   # fill in the three values
docker compose up -d
```

Run a single replica: SQLite lives on the volume. The container runs as the `node` user (uid 1000), so
the volume must be writable by it.

## First run

1. Open `SPAR_URL`, enter the setup token and create the admin account.
2. Optionally add a Claude API key (explains vulnerabilities in plain words).
3. **Connect GitHub.** spar creates a private GitHub App for this server through GitHub's
   [manifest flow](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest).
   Enter the organization that owns your repositories (or leave it empty for your personal account):
   a private App can only be installed on the account that owns it. Confirm it on GitHub.
4. GitHub then asks where to install it. Choose the repositories spar should work on.
5. spar opens a PR in each repository adding `.github/workflows/spar.yml`. Merge it to turn spar on there.
   When a later spar version (or another `SPAR_TIMEZONE`) needs a different workflow, spar proposes the
   change the same way, in one PR per repository.

If `SPAR_URL` is not reachable from the internet (localhost, a private IP, an internal name), GitHub
cannot deliver webhooks, so the App is created without one and spar polls GitHub instead.

## Develop

```sh
pnpm install
pnpm test                      # server unit and end-to-end tests (against a fake GitHub API)
cp .env.example .env           # set SPAR_URL=http://localhost:3000 and DATABASE_PATH=./spar.db
pnpm dev:server                # API on :3000
pnpm dev:web                   # UI on :5173, proxied to the API
```

Schema changes: edit `apps/server/src/db/schema.ts`, then `pnpm --filter @spar/server db:generate`.
Migrations run automatically on start.

## Layout

- `apps/server`: NestJS API, Drizzle + SQLite, GitHub App integration
- `apps/web`: React UI, built into the image and served by the server
- The GitHub Action the setup PR's workflow calls lives in its own public repository, [swiftmade/spar-action](https://github.com/swiftmade/spar-action).

## License

[Apache-2.0](LICENSE). The licenses of the software inside spar are listed in Settings, and in `THIRD_PARTY_LICENSES.txt` in the image.
