import type { Severity } from '../db/schema.js';
import { issueKeyFor } from '../scans/grouping.js';
import { severity as trivySeverity, type NormalizedFinding, type ScanResults } from '../scans/results.js';
import type { AgentReport } from './report-schema.js';

/**
 * Turns an agent's facts into findings. Rules live here, on the server, so they and their severities can
 * change without upgrading agents. Each finding belongs to an area; an area whose facts are missing from
 * a report (its collector failed) is not "completed", so its open findings are not marked fixed.
 */

/** One release line from endoflife.date (its v1 API). */
export interface Release {
  name: string;
  isEol: boolean;
  eolFrom: string | null;
  latest: { name: string } | null;
}
export type EolData = Map<string, Release[] | null>;

const OS_PRODUCTS: Record<string, string> = {
  ubuntu: 'ubuntu', debian: 'debian', rhel: 'rhel', almalinux: 'almalinux', rocky: 'rocky-linux', centos: 'centos',
  alpine: 'alpine', amzn: 'amazon-linux', fedora: 'fedora', 'opensuse-leap': 'opensuse', sles: 'sles',
};
const RUNTIME_PRODUCTS: Record<string, string> = {
  php: 'php', nodejs: 'nodejs', python: 'python', ruby: 'ruby', nginx: 'nginx', apache: 'apache-http-server',
  mysql: 'mysql', mariadb: 'mariadb', postgresql: 'postgresql', redis: 'redis', mongodb: 'mongodb',
};
/** Official Docker images whose tag is the product's version. */
const IMAGE_PRODUCTS: Record<string, string> = {
  php: 'php', node: 'nodejs', python: 'python', ruby: 'ruby', nginx: 'nginx', httpd: 'apache-http-server',
  mysql: 'mysql', mariadb: 'mariadb', postgres: 'postgresql', redis: 'redis', mongo: 'mongodb',
};
const LABEL: Record<string, string> = {
  php: 'PHP', nodejs: 'Node.js', python: 'Python', ruby: 'Ruby', nginx: 'nginx', 'apache-http-server': 'Apache httpd',
  mysql: 'MySQL', mariadb: 'MariaDB', postgresql: 'PostgreSQL', redis: 'Redis', mongodb: 'MongoDB',
};

/** Data stores and control planes that should never face the network. Keyed by process, then by port. */
const DATASTORE_PROCESSES: Record<string, string> = {
  'redis-server': 'Redis', mysqld: 'MySQL', mariadbd: 'MariaDB', postgres: 'PostgreSQL', mongod: 'MongoDB',
  memcached: 'Memcached', etcd: 'etcd', 'beam.smp': 'RabbitMQ', couchdb: 'CouchDB', influxd: 'InfluxDB', 'clickhouse-serv': 'ClickHouse',
};
const DATASTORE_PORTS: Record<number, string> = {
  2375: 'the Docker API', 2376: 'the Docker API', 6379: 'Redis', 3306: 'MySQL', 5432: 'PostgreSQL', 27017: 'MongoDB',
  9200: 'Elasticsearch', 11211: 'Memcached', 2379: 'etcd', 5984: 'CouchDB', 9042: 'Cassandra', 8086: 'InfluxDB',
};
/** Official images of the same data stores, for ports Docker publishes. */
const DATASTORE_IMAGES: Record<string, string> = {
  redis: 'Redis', mysql: 'MySQL', mariadb: 'MariaDB', postgres: 'PostgreSQL', mongo: 'MongoDB', memcached: 'Memcached',
  elasticsearch: 'Elasticsearch', opensearch: 'OpenSearch', rabbitmq: 'RabbitMQ', couchdb: 'CouchDB', influxdb: 'InfluxDB', clickhouse: 'ClickHouse',
};
const APP_PROCESSES = /^(node|nodejs|bun|deno|python[0-9.]*|gunicorn|uvicorn|ruby|puma|unicorn|java|php|dotnet)$/;
const WEB_SERVERS = /^(nginx|apache2|httpd|caddy|traefik|haproxy|envoy)$/;
const DISTRO_PATH = /^\/(usr\/)?s?bin\//;

export function productsFor(r: AgentReport): string[] {
  const out = new Set<string>();
  const os = OS_PRODUCTS[r.host.os.id];
  if (os) out.add(os);
  for (const rt of r.runtimes) if (RUNTIME_PRODUCTS[rt.name]) out.add(RUNTIME_PRODUCTS[rt.name]);
  for (const c of r.docker?.containers ?? []) {
    const img = officialImage(c.image);
    if (img) out.add(img.product);
  }
  return [...out];
}

/** The release line a version belongs to: the longest release name it equals or starts with ("7.4" for 7.4.3). */
export function releaseOf(releases: Release[], version: string): Release | null {
  let best: Release | null = null;
  for (const r of releases) {
    if ((version === r.name || version.startsWith(`${r.name}.`)) && (!best || r.name.length > best.name.length)) best = r;
  }
  return best;
}

function officialImage(image: string): { product: string; version: string; repo: string } | null {
  const m = /^(?:docker\.io\/)?(?:library\/)?([a-z0-9-]+):(\d+(?:\.\d+)*)/.exec(image);
  if (!m || !IMAGE_PRODUCTS[m[1]]) return null;
  return { product: IMAGE_PRODUCTS[m[1]], version: m[2], repo: m[1] };
}

const isLoopback = (address: string) => address.startsWith('127.') || address === '::1';
const imageRepo = (image: string) => image.split('@')[0].split(':')[0].split('/').pop()!.replace(/-server$/, '');

/** Whether a firewall entry ("6379/tcp", "3306,6379/tcp", "6000:7000/tcp", "8080 (v6)") opens `port`. */
export function allows(entry: string, port: number): boolean {
  const ports = entry.replace(/\s*\(v6\)$/, '').split(/[/\s]/)[0];
  return ports.split(',').some((p) => {
    const [from, to = from] = p.split(':').map(Number);
    return port >= from && port <= to;
  });
}
const cmp = (a: string, b: string) => a.localeCompare(b, undefined, { numeric: true });

export function evaluate(r: AgentReport, eol: EolData): ScanResults {
  const out: NormalizedFinding[] = [];
  const completed: string[] = [];
  const failed: string[] = [];
  const area = (name: string, ok: boolean) => (ok ? completed : failed).push(name);
  const add = (tool: string, key: string, severity: Severity, title: string, details: { message: string; why?: string; fix?: string; [k: string]: unknown }) =>
    out.push({ fingerprint: key, issueKey: `single:${key}`, kind: 'host', tool, ruleId: key.split(':').slice(0, 2).join(':'), title, severity, file: null, line: null, vulnerabilityId: null, details });

  // --- End of life: the OS, runtimes on the host, and official images in containers ---
  const products = productsFor(r);
  area('agent:eol', products.every((p) => eol.get(p)));
  const osProduct = OS_PRODUCTS[r.host.os.id];
  const osRelease = osProduct && eol.get(osProduct) ? releaseOf(eol.get(osProduct)!, r.host.os.versionId) : null;
  if (osRelease?.isEol) {
    add('agent:eol', 'host:os-eol', 'high', `${r.host.os.prettyName} no longer gets security updates`, {
      message: `Support for ${r.host.os.prettyName} ended${osRelease.eolFrom ? ` on ${osRelease.eolFrom}` : ''}. New vulnerabilities in its packages are not fixed any more.`,
      fix: 'Move to a supported release: upgrade in place, or (usually safer) build a new server on a current release and move the apps over.',
    });
  }
  for (const rt of r.runtimes) {
    const product = RUNTIME_PRODUCTS[rt.name];
    const releases = product && eol.get(product);
    if (!releases || !rt.version) continue;
    const rel = releaseOf(releases, rt.version);
    if (!rel) continue;
    const label = `${LABEL[product]} ${rt.version}`;
    // A distribution's own package (in /usr/bin) keeps getting fixes from the distribution while the OS is
    // supported, whatever its upstream version says; its vulnerabilities show up as OS package findings.
    const distro = DISTRO_PATH.test(rt.path);
    if (rel.isEol) {
      if (distro && osRelease?.isEol) continue; // the OS finding covers it: upgrading the OS upgrades it
      add('agent:eol', `host:runtime-eol:${rt.name}:${rt.path}`, distro ? 'low' : 'high', `${label} is past its end of life`, {
        message: distro
          ? `Upstream support for ${LABEL[product]} ${rel.name} ended${rel.eolFrom ? ` on ${rel.eolFrom}` : ''}. ${r.host.os.prettyName} still patches its own package, but frameworks and libraries are dropping support for it.`
          : `${LABEL[product]} ${rel.name} gets no security fixes since ${rel.eolFrom ?? 'its end of life'}. It runs from ${rt.path}.`,
        fix: `Upgrade to a supported ${LABEL[product]} release and test the app on it.`,
      });
    } else if (!distro && rel.latest && cmp(rt.version, rel.latest.name) < 0) {
      add('agent:eol', `host:runtime-outdated:${rt.name}:${rt.path}`, 'medium', `${label} is behind on fixes: ${rel.latest.name} is out`, {
        message: `${rt.path} is ${rt.version}; the ${rel.name} line is at ${rel.latest.name}. Patch releases usually include security fixes.`,
        fix: `Update to ${LABEL[product]} ${rel.latest.name}.`,
      });
    }
  }
  for (const c of r.docker?.containers ?? []) {
    const img = officialImage(c.image);
    const releases = img && eol.get(img.product);
    const rel = releases ? releaseOf(releases, img.version) : null;
    if (img && rel?.isEol) {
      add('agent:eol', `host:image-eol:${c.name}`, 'high', `Container ${c.name} runs ${LABEL[img.product]} ${img.version}, past its end of life`, {
        message: `The image ${c.image} is ${LABEL[img.product]} ${rel.name}, which gets no security fixes since ${rel.eolFrom ?? 'its end of life'}.`,
        fix: `Move the container to a supported ${img.repo} tag and rebuild.`,
      });
    }
  }

  // --- Network exposure, from what listens (read from /proc on the host; nothing is scanned) ---
  // Without root, other users' sockets have no owner, so the rules below would see nothing to report.
  area('agent:listeners', !r.errors.listeners && !r.errors.privileges);
  const fw = r.firewall;
  // Blocked only when the firewall denies by default and its complete allow-list (rulesKnown) misses the port.
  const rulesKnown = !!fw?.active && fw.defaultDeny === true && fw.rulesKnown === true;
  const blocks = (port: number) => rulesKnown && !(fw!.allowed ?? []).some((a) => allows(a, port));
  const firewallNote = (port: number) =>
    blocks(port)
      ? ` The ${fw!.tool} firewall blocks the port today.`
      : fw?.active && !rulesKnown
        ? ` The ${fw.tool} firewall is on, but spar could not read which ports it allows.`
        : fw?.active
          ? ` The ${fw.tool} firewall does not block it.`
          : ' No host firewall blocks it.';
  const exposed = (port: number, what: string, message: string, fix: string, blocked: boolean, tool: string) =>
    add(tool, `host:exposed:${port}`, blocked ? 'low' : port === 2375 || port === 2376 ? 'critical' : 'high', `${what} accepts connections from the network on port ${port}`, {
      message: `${message} A cloud firewall in front of the server is not visible to spar.`,
      why: `${what} is meant for the apps on this server, not the internet. Exposed instances are found by internet-wide scans within hours.`,
      fix,
    });
  const seen = new Set<number>();
  const webFront = r.listeners.some((l) => !isLoopback(l.address) && (l.port === 80 || l.port === 443) && WEB_SERVERS.test(l.process ?? ''));
  for (const l of r.listeners) {
    // docker-proxy sockets are judged from the containers' published ports, below.
    if (isLoopback(l.address) || !l.proto.startsWith('tcp') || l.process === 'docker-proxy') continue;
    if (seen.has(l.port)) continue; // IPv4 and IPv6 sockets of one service
    seen.add(l.port);
    const where = l.address === '0.0.0.0' || l.address === '::' ? 'on every network interface' : `on ${l.address}`;
    const what = DATASTORE_PROCESSES[l.process ?? ''] ?? DATASTORE_PORTS[l.port];
    if (what) {
      exposed(
        l.port,
        what,
        `${l.process ?? 'A process'} listens on port ${l.port} ${where}.${firewallNote(l.port)}`,
        `Bind it to 127.0.0.1 (or a private interface) in its configuration${blocks(l.port) ? ', so one firewall change cannot expose it' : ''}.`,
        blocks(l.port),
        'agent:listeners',
      );
      continue;
    }
    if (webFront && APP_PROCESSES.test(l.process ?? '') && l.port !== 80 && l.port !== 443 && !blocks(l.port)) {
      add('agent:listeners', `host:app-direct:${l.port}`, 'medium', `${l.process} on port ${l.port} can be reached without going through the web server`, {
        message: `${l.process} listens on port ${l.port} ${where}, next to a web server on 80/443. Requests to :${l.port} skip whatever the web server adds: TLS, headers, rate limits, access rules.`,
        fix: `Bind the app to 127.0.0.1 and let the web server proxy to it, or block port ${l.port} in the firewall.`,
      });
    }
    if (APP_PROCESSES.test(l.process ?? '') && l.user === 'root' && !l.container) {
      add('agent:listeners', `host:app-root:${l.port}`, 'medium', `${l.process} serving port ${l.port} runs as root`, {
        message: `The process listening on port ${l.port} (pid ${l.pid ?? '?'}) runs as root. A bug in the app becomes full control of the server.`,
        fix: 'Run it as an unprivileged user (User= in its systemd unit, or the process manager’s user setting). For ports below 1024, put a web server in front or grant CAP_NET_BIND_SERVICE.',
      });
    }
  }
  for (const rt of r.runtimes) {
    if (rt.name === 'php' && rt.users.length > 0 && rt.users.every((u) => u === 'root')) {
      add('agent:listeners', `host:php-root:${rt.path}`, 'medium', `PHP runs as root (${rt.path})`, {
        message: 'Every PHP process runs as root, so any PHP code (including an uploaded file) can do anything on the server.',
        fix: 'Set user and group in the PHP-FPM pool (e.g. www-data) and reload PHP-FPM.',
      });
    }
  }

  // --- SSH: its effective settings (sshd -T) ---
  area('agent:ssh', !r.errors.ssh);
  const ssh = r.ssh?.settings;
  // With socket activation (Ubuntu 22.10+), systemd holds sshd's port until someone connects.
  const sshPublic =
    r.listeners.length === 0 || r.listeners.some((l) => !isLoopback(l.address) && (l.process === 'sshd' || String(l.port) === ssh?.port));
  if (ssh && sshPublic) {
    const passwords = ssh.passwordauthentication === 'yes' || ssh.kbdinteractiveauthentication === 'yes';
    if (ssh.permitemptypasswords === 'yes') {
      add('agent:ssh', 'host:ssh:empty-passwords', 'critical', 'SSH lets accounts with an empty password log in', {
        message: 'sshd has PermitEmptyPasswords yes: any account without a password can be logged into remotely.',
        fix: 'Set PermitEmptyPasswords no in /etc/ssh/sshd_config and reload sshd.',
      });
    }
    if (ssh.permitrootlogin === 'yes' && passwords) {
      add('agent:ssh', 'host:ssh:root-password', 'high', 'Root can log in over SSH with a password', {
        message: 'sshd allows root logins and password authentication. Bots try root passwords on every public server, all day.',
        fix: 'Log in with keys, then set PermitRootLogin prohibit-password (or no) and PasswordAuthentication no, and reload sshd.',
      });
    } else if (passwords) {
      add('agent:ssh', 'host:ssh:passwords', 'medium', 'SSH accepts passwords', {
        message: 'sshd allows password logins, so every account is one guessed or reused password away from a shell.',
        fix: 'Make sure your keys work, then set PasswordAuthentication no (and KbdInteractiveAuthentication no) and reload sshd.',
      });
    } else if (ssh.permitrootlogin === 'yes') {
      add('agent:ssh', 'host:ssh:root-login', 'low', 'Root can log in over SSH (with a key)', {
        message: 'sshd allows logging in as root directly. Logging in as a named user and using sudo leaves a trail of who did what.',
        fix: 'Set PermitRootLogin no (or prohibit-password) once everyone has their own account.',
      });
    }
  }

  // --- Containers: how they are run ---
  area('agent:docker', !r.errors.docker);
  for (const c of r.docker?.containers ?? []) {
    for (const p of c.ports) {
      const what = DATASTORE_IMAGES[imageRepo(c.image)] ?? DATASTORE_PORTS[p.containerPort];
      if (!what || isLoopback(p.hostIp) || p.proto !== 'tcp') continue;
      // Docker publishes ports by editing iptables itself, ahead of ufw and firewalld rules.
      exposed(
        p.hostPort,
        what,
        `Container ${c.name} (${c.image}) publishes port ${p.hostPort} on ${p.hostIp || '0.0.0.0'}. Docker publishes ports ahead of the host firewall (ufw, firewalld), so it does not protect them.`,
        `Publish it on loopback only (ports: "127.0.0.1:${p.hostPort}:${p.containerPort}"), or drop the port mapping and reach it over a Docker network.`,
        false,
        'agent:docker',
      );
    }
    if (c.privileged) {
      add('agent:docker', `host:docker-privileged:${c.name}`, 'high', `Container ${c.name} runs privileged`, {
        message: `${c.name} (${c.image}) runs with --privileged: it can reach the host's devices and kernel, so escaping it is easy.`,
        fix: 'Drop privileged mode and add only the capabilities it needs (cap_add), if any.',
      });
    }
    if (c.dockerSocket) {
      add('agent:docker', `host:docker-socket:${c.name}`, 'high', `Container ${c.name} can control Docker`, {
        message: `${c.name} (${c.image}) has the Docker socket mounted. Whoever controls it can start a container that mounts the host's disk: it amounts to root on the server.`,
        fix: 'Remove the docker.sock mount, or put a filtering proxy in front of it that allows only what the container needs.',
      });
    }
  }

  // --- Patching ---
  area('agent:updates', !r.errors.updates && !r.errors.host);
  if (r.updates && r.updates.security > 0) {
    add('agent:updates', 'host:security-updates', 'medium', `${r.updates.security} security ${r.updates.security === 1 ? 'update is' : 'updates are'} waiting to be installed`, {
      message: `${r.updates.manager} has ${r.updates.security} security updates (${r.updates.pending} updates in all) that are not installed.`,
      fix: r.updates.manager === 'apt' ? 'Install them (apt-get upgrade), and consider unattended-upgrades for security updates.' : 'Install them with the package manager, and consider automatic security updates.',
    });
  }
  for (const rt of r.runtimes) {
    if (!rt.restartPending) continue;
    add('agent:updates', `host:restart:${rt.path}`, 'low', `${rt.path} was updated, but the old version is still running`, {
      message: `${rt.path} changed on disk since its processes started, usually because of an upgrade. Until they restart, the fixes in it do not apply.`,
      fix: 'Restart the service (systemctl restart …), or reboot.',
    });
  }
  const lastReboot = r.maintenance?.lastReboot;
  if (lastReboot?.problem) {
    add('agent:updates', 'host:maintenance-reboot', 'medium', 'The maintenance reboot did not do its job', {
      message: `On ${lastReboot.at}: ${lastReboot.problem}.`,
      fix: lastReboot.rebooted
        ? 'Check which kernel the boot loader starts by default (grub-set-default, or /etc/default/grub), then reboot.'
        : 'If someone cancelled it on purpose, nothing to do; otherwise check the system log around that time.',
    });
  }
  if (r.host.rebootRequired) {
    const kernel = r.host.kernelLatest && r.host.kernelLatest !== r.host.kernelRunning;
    add('agent:updates', 'host:reboot', 'low', 'Installed updates wait for a reboot', {
      message: kernel
        ? `The server runs kernel ${r.host.kernelRunning}, but ${r.host.kernelLatest} is installed. Kernel fixes only apply after a reboot.`
        : 'Updates were installed that only take effect after a reboot.',
      fix: 'Reboot at a quiet moment.',
    });
  }

  // --- Vulnerable OS packages (trivy, package databases only). Only those with a fix: the rest are not actionable. ---
  area('trivy', !!r.packages && !r.errors.packages);
  const pkgs = new Map<string, NormalizedFinding>();
  for (const v of r.packages?.vulns ?? []) {
    if (!v.fixed) continue;
    const source = v.source || v.package;
    const key = `os:${source}:${v.id}`;
    const known = pkgs.get(key);
    if (known) {
      (known.details.binaries as string[]).push(v.package);
      continue;
    }
    const details = { ecosystem: r.host.os.id, package: source, binaries: [v.package], installedVersion: v.installed, fixedVersion: v.fixed, url: null };
    pkgs.set(key, {
      fingerprint: key,
      issueKey: issueKeyFor({ kind: 'dependency', file: null, fingerprint: key, details }),
      kind: 'dependency',
      tool: 'trivy',
      ruleId: v.id,
      title: v.title || v.id,
      severity: trivySeverity(v.severity),
      file: null,
      line: null,
      vulnerabilityId: v.id,
      details,
    });
  }
  out.push(...pkgs.values());
  return { completed, failed, findings: out };
}
