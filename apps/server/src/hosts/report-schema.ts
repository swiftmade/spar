import { z } from 'zod';

/** What spar-agent sends (github.com/swiftmade/spar-agent, internal/report). Validated, with limits. */

const str = (max = 500) => z.string().max(max);
const list = <T extends z.ZodType>(item: T, max = 2000) => z.array(item).max(max).nullish().transform((v) => v ?? []);

export const agentReportSchema = z.object({
  schema: z.literal(1),
  agentVersion: str(50),
  collectedAt: z.iso.datetime({ offset: true }),
  host: z.object({
    hostname: str(255),
    os: z.object({ id: str(50), idLike: str(100).optional(), versionId: str(50), prettyName: str(200) }),
    arch: str(20),
    kernelRunning: str(200),
    kernelLatest: str(200).optional(),
    uptimeSeconds: z.number(),
    rebootRequired: z.boolean().nullable(),
  }),
  listeners: list(
    z.object({
      proto: z.enum(['tcp', 'tcp6', 'udp', 'udp6']),
      address: str(64),
      port: z.number().int().min(0).max(65535),
      process: str(64).optional(),
      pid: z.number().int().optional(),
      user: str(64).optional(),
      container: str(64).optional(),
    }),
  ),
  runtimes: list(
    z.object({
      name: str(50),
      version: str(100),
      path: str(1000),
      users: z.array(str(64)).max(100).nullish().transform((v) => v ?? []),
      processes: z.number().int(),
      restartPending: z.boolean().optional(),
      note: str(500).optional(),
    }),
    200,
  ),
  ssh: z.object({ settings: z.record(str(100), str(2000)) }).nullable(),
  firewall: z
    .object({
      tool: str(30),
      active: z.boolean(),
      defaultDeny: z.boolean().nullable(),
      allowed: z.array(str(200)).max(1000).optional(),
      /** True when `allowed` is the firewall's complete list of open ports; absent from older agents. */
      rulesKnown: z.boolean().optional(),
    })
    .nullable(),
  docker: z
    .object({
      version: str(50),
      containers: list(
        z.object({
          id: str(64),
          name: str(255),
          image: str(500),
          privileged: z.boolean(),
          networkMode: str(100),
          user: str(100),
          dockerSocket: z.boolean(),
          ports: list(z.object({ hostIp: str(64), hostPort: z.number().int(), containerPort: z.number().int(), proto: str(10) }), 500),
        }),
        1000,
      ),
    })
    .nullable(),
  updates: z.object({ manager: str(20), pending: z.number().int(), security: z.number().int() }).nullable(),
  packages: z
    .object({
      scanner: str(30),
      version: str(50),
      vulns: list(
        z.object({
          id: str(100),
          package: str(200),
          source: str(200).optional(),
          installed: str(200),
          fixed: str(500).optional(),
          severity: str(20),
          title: str(1000).optional(),
          status: str(50).optional(),
        }),
        50_000,
      ),
    })
    .nullable(),
  sites: list(
    z.object({ server: str(20), names: z.array(str(255)).max(500), listen: z.array(str(200)).max(50), root: str(1000).optional(), upstream: str(1000).optional() }),
    1000,
  ),
  maintenance: z
    .object({
      allowed: z.boolean(),
      windowInstalled: z.boolean(),
      held: z.boolean(),
      lastReboot: z
        .object({
          at: z.iso.datetime({ offset: true }),
          kernelBefore: str(200),
          expectedKernel: str(200).optional(),
          kernelAfter: str(200),
          rebooted: z.boolean(),
          ok: z.boolean(),
          problem: str(500).optional(),
        })
        .optional(),
    })
    .nullish()
    .transform((v) => v ?? null),
  errors: z.record(str(50), str(2000)).nullish().transform((v) => v ?? {}),
});

export type AgentReport = z.infer<typeof agentReportSchema>;
