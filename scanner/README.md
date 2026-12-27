# Patchable Scanner

The engine behind Patchable: given a single domain, run an outside-in security
audit and emit plain-English findings with LLM-ready fix prompts.

**Naming:** See [patchable-app/naming.md](../patchable-app/naming.md) for canonical terms (site, scan, finding, report). All agents and contributors should use that vocabulary.

```
go run ./cmd/patchable scan --reporter html --out report.html example.com && open report.html
```

See `cmd/patchable/main.go` for the full flag set.

### HTTP worker (Railway)

```bash
patchable serve   # listens on $PORT, POST /run to trigger a scan
```

#### Serverless sleep / wake

Production uses Railway **Serverless** (scale to zero when idle). `railway.toml`
sets `healthcheckPath = "/health"` with a 300s timeout.

| Event | What happens |
|-------|----------------|
| **Sleep** | Railway stops the container after idle (platform-defined timeout). The process cannot log sleep — it is terminated. |
| **Cold wake** | First HTTP request after scale-to-zero starts a new container. Logs `patchable lifecycle: server started` then `patchable lifecycle: cold wake` on the first request. |
| **Idle wake** | Same process, no request for ≥30s, then a new request. Logs `patchable lifecycle: idle wake`. |
| **Intentional wake** | API `ScannerClientService.wakeScanner()` or admin **Wake** button — retries `GET /health`. Scan trigger `POST /run` also wakes the worker (502 retries on cold start). |

**Why admin health is often green:** `AdminService.getDashboardStats()` calls
`probeHealth()` on every dashboard load, which hits `GET /health` and likely
wakes the scanner before the UI renders. Railway's deploy healthcheck also
polls `/health`.

Lifecycle lines are always emitted (separate from `PATCHABLE_VERBOSE` scan
detail). Grep Railway logs for `patchable lifecycle:` to correlate wakes with
dashboard loads and scan triggers.

`POST /run` body:

```json
{
  "scanId": "cuid",
  "target": "https://example.com",
  "webhookUrl": "http://api.railway.internal:8080/api/internal/scans/cuid/events",
  "webhookSecret": "shared-secret"
}
```

Returns `202` and runs the scan asynchronously. Events POST to `webhookUrl` with
`X-Scanner-Secret` and `X-Scan-Id` headers.

**Railway env vars (scanner service):**

| Variable | Purpose |
|----------|---------|
| `PORT` | Set by Railway |
| `PATCHABLE_RENDERER` | Set in Dockerfile (`/app/renderer/index.js`) |

Enable **Serverless** in service settings. Use **4 GB** memory for full
Playwright + Lighthouse scans.

---

## Ground rules

These are the principles future work should hold to. They came out of real
choices we made building this; ignoring them tends to break the product.

### 1. No noise

> A leak is not a leak if what's leaked is public anyway.

Every finding the scanner emits must be actionable. If a check fires on
something the user can't or shouldn't do anything about, it's noise — and
noise destroys trust faster than missed findings.

Concrete examples we already enforce:

- Stripe `pk_live_*` / `pk_test_*` keys are designed to ship in browsers.
  Our regex only matches `sk_*` / `rk_*`.
- Supabase anon JWTs are detected, decoded, and skipped entirely — they're
  public by design.
- Google API keys are `warn` not `bad`, with copy that asks the user to
  check restrictions before treating it as an incident.
- Admin paths (`/admin`, `/wp-admin`) are deliberately NOT enumerated —
  "you have a login page" is not actionable.

Before adding a new check, ask: *if the typical site has this state, will
my finding be a problem or a shrug?* If it's a shrug, don't ship the check.

### 2. Fix prompts are for LLMs, not humans

Every catalog entry's `fix:` block is meant to be **copy-pasted into Claude
Code / Cursor / Copilot** in a codebase context. The user reads it once;
the LLM acts on it.

That means fix prompts should:

- State the goal in one sentence.
- Give exact code, config, or commands — not narrative.
- Reference framework-specific patterns (Next.js App Router, Vite,
  cert-manager, etc.) so the LLM can match what's in the repo.
- End with a **Verify** section the LLM can test against.
- Split irreversible "user must perform" actions (key rotation, audit log
  review) out from "codebase changes" so the LLM doesn't try to do them.

The `why:` block is for humans — keep that conversational.

### 3. PASS/FAIL is the user's mental model

Internally we track four statuses (`good`, `warn`, `bad`, `info`) and five
severities (`critical`, `high`, `medium`, `low`, `info`). That granularity is
useful for JSON/NDJSON integrations and for tuning copy per state.

The HTML report collapses to **PASS** and **FAIL** because that's what the
user actually wants to know. Don't reintroduce the 4-state surface in the
report UI. If you need a finer filter, severity is what's available on FAIL
rows.

### 4. Show passing checks, but not by default

The default view is "things that need attention." A scan that returns
nothing visible would look broken; a scan that lists 12 green checkmarks
buries the one real issue. The compromise: hide passing by default, expose
a *Show N passing checks* toggle.

When implementing a new check, write the `good` state copy too. It's part
of the product even if the user doesn't see it on first load.

### 5. Catalog: one entry per check concern, states inside

Don't create separate catalog entries for `hsts-missing` and `hsts-present`.
One entry, ID = `transport.hsts`, with a `states:` map:

```yaml
id: transport.hsts
default_severity: medium
states:
  good: { title, subtitle, why }
  bad:  { title, subtitle, why, fix }
```

The check decides the state at runtime and passes it to `Catalog.Render(id,
status, evidence)`. This kills the duplication that grows linearly with
checks.

### 6. Recon gathers facts. Checks render findings. Catalog renders copy.

Strict layering:

- `internal/recon/` only collects observable facts. No interpretation, no
  emitting findings. If recon throws an error fetching `/robots.txt`, it
  records the error on the response — it doesn't decide if that's a
  problem.
- `internal/checks/` reads from `sc.Recon`, decides status, emits findings.
  A check that needs new data must add it to recon, not fetch on its own.
- `finding/catalog/` owns user-facing text. Code never builds title /
  subtitle / why / fix strings.

This layering is also why we can iterate on copy by editing YAML — no Go
changes, no rebuild needed.

### 7. One HTTP client. One DNS resolver. Polite by default.

Everything outbound goes through `internal/httpclient.Client`. It has:

- A per-host `rate.Limiter` shared across all checks (3 RPS by default).
- A response cache keyed by canonical URL — *two checks asking for the same
  URL pay the network cost once.*
- A custom dialer that routes through our own DNS resolver, not the OS one.
- No retries. A 5xx, a 429 or a failed request is no answer: a check that got
  one may report what it found elsewhere, but never "all good"
  (`scancore.Conclude`). Nor is a 403 from a site that also answers 403 for a
  path that cannot exist, asked once per scan (`httpclient.LearnForbidden`).

If you're tempted to bypass the shared client, you're probably about to
break the polite contract or duplicate a fetch. Don't.

### 8. We don't authenticate, submit, or exploit

The scanner is passive-leaning. It will:

- Fetch a fixed path list and HTML the site already serves.
- Probe TLS handshakes at different version floors.
- Resolve DNS.
- BFS-crawl the JS asset graph (read-only, same-origin by default).

It will **not**:

- Log in.
- Submit forms.
- POST mutating requests (except XML-RPC `system.listMethods`, which is
  read-only).
- Brute force subdomains, ports, or paths.
- Send real exploit payloads.

A check that requires any of the above doesn't ship.

### 9. Detection without action = dead weight

A stack fingerprint label is only worth detecting if a downstream check or
pack uses it. We detect WordPress because we have a WordPress pack. We
detect Next.js because the asset graph uses the build ID to find the
manifest. We deliberately don't detect React vs Vue vs Svelte because no
check we have cares about the answer.

Same rule for any new detection: if it doesn't gate or shape a finding,
leave it out until it does.

### 10. Stable IDs are the contract

Check IDs (`transport.hsts`, `leak.openai-key`, etc.) appear in:

- The Go check (`check.ID()`).
- The catalog YAML (`id:` field).
- The NDJSON / JSON / webhook event stream (consumers may filter on them).
- The catalog sanity test (`requiredEntries` map).

Once an ID is in any of those places, **renaming it is a breaking change**.
If you must rename, do it across all four atomically and bump the event
`schema_version` if external consumers exist.

### 11. The event schema is a wire format

`report.Event` is the single tagged-union for everything the engine emits.
External tools (webhooks, JSON consumers, the HTML reporter) read it.
Adding optional fields is fine. Renaming or removing fields is a
`schema_version` bump.

The HTML reporter is allowed to import `internal/recon` to render the
"What we discovered" panel from typed structs — it's in the same module
tree. External consumers should read from the JSON view of the event
stream, not type-assert against private types.

### 12. Verify everything in the real world

Unit tests catch regressions; only smoke runs catch product-quality
problems. Before merging a check, run it against:

- The site it was designed for (a real WordPress install for WP checks, a
  Next.js site for asset-graph work, etc.).
- A site where the check *should not* fire (catch false positives — the
  `.env` check fix in this repo's history is the cautionary tale).
- `patchable.dev` itself — the product can't credibly audit other sites if
  its own scan doesn't come up clean.

---

## Adding a check

1. **Pick an ID** in `<family>.<thing>` form, lowercase, hyphens for words
   (e.g. `headers.coop`).

2. **Implement it** in a new file under `internal/checks/`. Embed the
   `scancore.Check` interface. Read facts from `sc.Recon`; never refetch.

3. **Register it** in `internal/checks/registry.go` (add to `All()`).

4. **Write the catalog entry** in `finding/catalog/data/<id>.yaml` with at
   least the `good` and `bad` (or `warn`) states.

5. **Add to the sanity test** in `finding/catalog/catalog_test.go`'s
   `requiredEntries` map — this is what makes CI fail until step 4 is done.

6. **Run it against three real sites** as in rule 12 above.

## Adding a catalog entry

Templates render against the check's `Evidence` map via Go's `text/template`.
Reference fields with `{{.FieldName}}`. The fields available are whatever
the check passes in its `finding.Evidence{}`, plus **stack fields** injected
on every render from `scan.recon.fingerprint` (see
[`finding/catalog/PROMPT_GUIDE.md`](finding/catalog/PROMPT_GUIDE.md)).

Stack evidence (always present; empty/false when not detected):

| Field | Type | Meaning |
|-------|------|---------|
| `TechnologiesSummary` | string | e.g. `Cloudflare (CDN), Render (hosting)` |
| `HostingPlatform` | string | First detected hosting provider display name |
| `CDN` | string | First detected CDN display name |
| `Framework` | string | First meta/frontend framework display name |
| `WebServer` | string | Detected web server or `Server` header |
| `StacksCSV` | string | Comma-separated canonical stack keys |
| `StackDetected` | bool | Any technology detected |
| `HasCloudflare`, `HasVercel`, `HasNetlify`, `HasRender`, `HasNginx`, `HasApache`, `HasCaddy`, `HasAWS`, `HasS3`, `HasCloudFront` | bool | Common platform flags for `{{if}}` branches |

Keep the structure consistent:

```yaml
id: family.thing
category: User-facing category name
default_severity: medium  # used for bad/warn states without their own override
states:
  good:
    severity: info
    title: "..."
    subtitle: "..."
    why: |
      ...
  bad:
    title: "..."
    subtitle: "..."
    why: |
      ...
    fix: |
      ...
```

`fix:` and `ai_prompt:` blocks should follow ground rule #2 and
[`finding/catalog/PROMPT_GUIDE.md`](finding/catalog/PROMPT_GUIDE.md) (stack-aware,
agent-first remediation for the free external scan).
