# Catalog prompt guide

How to write remediation copy for the **free external scan**. The user does not run the scan from their agent — Patchable's scanner runs externally, then the user **copies `ai_prompt`** from the report and pastes it into Cursor, Claude Code, or similar.

No file is deployed on the user's machine. Stack context comes from **recon fingerprint** (hosting, CDN, framework), injected into templates at render time — not from a repo bootstrap file.

See Linear **PAT-45** (stack evidence fields) and **PAT-46** (catalog rewrites).

---

## Two user-facing blocks + optional author draft

| Field | Audience | Role |
|-------|----------|------|
| `why` | Human | Plain language: what was found and why it matters. |
| `ai_prompt` | User's AI agent | **The only remediation the report shows.** Copy-paste brief the agent acts on step by step. |
| `fix` | Authors only (optional) | Draft notes while writing YAML. At render time, if `ai_prompt` is set, `fix` is **not** sent to the report. If `ai_prompt` is empty but `fix` is set, the scanner wraps `fix` in a standard agent prompt shell — prefer writing `ai_prompt` directly. |

Never ship operator runbooks in `fix` (no nginx/rsync click-paths). Put autonomous + manual steps inside `ai_prompt` per the sections below.

---

## How prompts are rendered

Catalog YAML uses Go `text/template`. Checks pass an `Evidence` map; templates reference `{{.FieldName}}`.

**Check-specific:** whatever the check passes (`Host`, `Hits`, `URL`, …).

**Stack (injected on every render):** from `scan.recon.fingerprint` via
`catalog.EnrichEvidenceWithStack` — see README “Adding a catalog entry” for the
full field list (`TechnologiesSummary`, `HostingPlatform`, `CDN`, `Framework`,
`HasCloudflare`, `HasVercel`, `HasRender`, …).

Use conditionals for **fix strategy**, not a separate YAML file per stack combo.

---

## Agent behavior: what every `ai_prompt` must enforce

Tell the user's agent **how to work**, not only what to fix.

### Priority order

1. **Autonomous / MCP first** — If the task can be done in the repo or via available tools, instruct the agent to do it: read files, edit config, run terminal commands, run tests. Mention MCP when relevant (browser, terminal, platform APIs the user has connected). Do not ask the human to do work the agent can do.

2. **Manual only when necessary** — Console-only actions require explicit human steps: revoke a token in a vendor dashboard, DNS record changes, dashboard-only settings with no repo/API path.

3. **Manual steps must be concrete** — When manual work is required:
   - Numbered step-by-step instructions
   - Exact menu path (e.g. Cloudflare → **Security** → **WAF** → **Custom rules** → **Create rule**)
   - Direct links where stable (see [Stable console links](#stable-console-links))
   - What to enter, what to click, how to verify success

4. **Stack-aware branching** — Use injected recon evidence to pick the autonomous path or the right manual console. Do not assume Docker, nginx, or rsync when evidence points elsewhere.

### Anti-patterns

- Generic "fix your deploy pipeline" with no agent actions
- nginx / rsync / Docker defaults when `{{.CDN}}` or `{{.HostingPlatform}}` says Cloudflare, Vercel, Render, S3, …
- Dashboard click-paths for work the agent could do in `vercel.json`, `wrangler.toml`, `netlify.toml`, or repo config
- Pixel-perfect UI tutorials for repo-level fixes

---

## Fix strategies (reuse, don't multiply files)

Most findings branch on a small set of **approaches**, not every hosting permutation:

| Strategy | When | Agent-first | Manual fallback |
|----------|------|-------------|-----------------|
| **Platform config** | Vercel, Netlify, Render, Next.js | Edit `vercel.json`, `_headers`, `next.config`, `render.yaml` | Rare — platform dashboard only if no repo access |
| **CDN edge** | Cloudflare, Fastly | Scaffold Worker / config in repo if present | WAF / Workers dashboard + link |
| **Origin / reverse proxy** | nginx, Caddy, Apache in repo | Edit server config in repo | — |
| **Publish pipeline** | S3 static, bad deploy artifact | Fix CI, `.dockerignore`, build output path | — |
| **Vendor secret rotation** | Leaked API keys | Remove secret from repo after rotation | Revoke + create new key (always manual first) |

One `ai_prompt` per finding with `{{if .HasCloudflare}}` / `{{else if .HasVercel}}` branches — not 83 × 8 separate files.

Good reference: `transport.hsts` — one prompt, priority order across layers.

---

## Recommended `ai_prompt` structure

```yaml
ai_prompt: |
  ## Observed stack
  {{.TechnologiesSummary}}

  ## Goal
  One sentence: what "fixed" looks like.

  ## 1. Autonomous (do first)
  - Inspect [specific files — branch on stack evidence]
  - Apply [concrete change]
  - Use available MCP / terminal tools; do not delegate repo work to the human

  ## 2. Manual (human only if step 1 cannot complete)
  Only if no repo or API path exists:
  1. Open [direct link]
  2. Navigate: Menu → Submenu → Action
  3. Set [field] to [value]
  4. Save / confirm

  ## 3. Verify
  - Commands the agent can run (curl, grep, test)
  - Expected outcome
```

Split **irreversible** steps (revoke token) into section 2 *before* repo cleanup, or call them out at the top of `fix` for humans.

---

## Human `fix` block (short)

Example shape:

```yaml
fix: |
  Dev artifacts are reachable on your site. Copy the agent prompt below into
  Cursor or Claude Code — it will use your detected stack ({{.CDN}},
  {{.HostingPlatform}}) to fix the publish pipeline or add edge blocks.

  If `.npmrc` was exposed: rotate your npm token first at
  https://www.npmjs.com/settings/~/tokens before running the prompt.
```

---

## Stable console links

Prefer vendor root or settings URLs that stay stable. Put the link on the step that needs it.

| Vendor | Link |
|--------|------|
| Cloudflare dashboard | https://dash.cloudflare.com/ |
| Vercel dashboard | https://vercel.com/dashboard |
| Netlify | https://app.netlify.com/ |
| Render | https://dashboard.render.com/ |
| npm tokens | https://www.npmjs.com/settings/~/tokens |
| Anthropic keys | https://console.anthropic.com/settings/keys |
| OpenAI keys | https://platform.openai.com/api-keys |
| Stripe keys | https://dashboard.stripe.com/apikeys |
| GitHub tokens | https://github.com/settings/tokens |
| Google Cloud credentials | https://console.cloud.google.com/apis/credentials |
| HSTS preload (optional, later) | https://hstspreload.org/ |

When a deep link is zone- or project-specific, say which dashboard section to open after login.

---

## Stack injection cost model

Prompts are **template-rendered at scan time** — no Patchable LLM call. Stack facts are injected on every failing finding for ~$0 API cost. The user's agent (Cursor/Claude) runs when they paste; that cost is on them.

Do not generate click-by-click UI steps for repo work — the agent navigates current UIs. Do generate click-by-click steps when the human must use a console the agent cannot reach.

---

## Pilot findings (rewrite first)

- `exposure.vcs-files`
- `exposure.env`, `exposure.git-config`
- `transport.hsts`, `headers.*`
- `source-maps`, `sentry-source-maps-public`

---

## Checklist before merging catalog copy

- [ ] `why` is human-readable; `fix` has no nginx/rsync/docker runbooks
- [ ] `ai_prompt` opens with observed stack (`{{.TechnologiesSummary}}` or `{{if .HasCloudflare}}` branches)
- [ ] Autonomous steps come before manual steps
- [ ] Manual steps have numbered paths, links, and verification
- [ ] Branches match stack evidence, not generic assumptions
- [ ] Verify section uses commands the agent can run
- [ ] `catalog_test.go` `requiredEntries` still passes; templates parse against empty evidence
