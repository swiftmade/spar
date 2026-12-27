# spar

Self-hosted security for small teams. spar checks your GitHub repositories, domains and Linux servers with
free, open-source tools and gives you one list of what to fix, ranked by what attackers actually use.

- **Repositories**: vulnerable dependencies and infrastructure mistakes (trivy), risky code (opengrep) and
  leaked secrets (gitleaks), on every push, on pull requests and once a week. The weekly scan also looks for
  secrets in git history. Scans run in your own GitHub Actions through
  [swiftmade/spar-action](https://github.com/swiftmade/spar-action); spar never clones your code.
- **Domains**: headers, TLS, DNS and exposed files, checked every day from outside, and pentests on request.
- **Servers**: what listens, what is outdated and how it is set up, reported by
  [spar-agent](https://github.com/swiftmade/spar-agent).

Beta. The documentation is at **https://spar.swiftmade.dev/docs**.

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

```sh
echo "SPAR_URL=http://localhost:3000
SPAR_SECRET_KEY=$(openssl rand -hex 32)
SPAR_SETUP_TOKEN=$(openssl rand -hex 16)" > spar.env

docker run -d --name spar --restart unless-stopped -p 127.0.0.1:3000:3000 \
  --env-file spar.env -v spar-data:/data ghcr.io/swiftmade/spar
```

Open http://localhost:3000 and use the setup token from `spar.env`. [docker-compose.yml](docker-compose.yml)
does the same with Docker Compose. HTTPS, updates and backups are in
[the documentation](https://spar.swiftmade.dev/docs#server).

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

## Release

Push a tag like `v0.1.0`. [release.yml](.github/workflows/release.yml) runs the tests, builds the image for
Intel/AMD and ARM, starts each one, and publishes `ghcr.io/swiftmade/spar:0.1.0` and `:latest`.

## Layout

- `apps/server`: NestJS API, Drizzle + SQLite, GitHub App integration
- `apps/web`: React UI, built into the image and served by the server
- The GitHub Action the setup PR's workflow calls lives in its own public repository, [swiftmade/spar-action](https://github.com/swiftmade/spar-action).

## License

[Apache-2.0](LICENSE). The licenses of the software inside spar are listed in Settings, and in `THIRD_PARTY_LICENSES.txt` in the image.
