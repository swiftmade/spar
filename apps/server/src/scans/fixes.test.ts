import { describe, expect, it } from 'vitest';
import { type FixableIssue, groupFixes } from './fixes.js';

const asset = (id: number, name: string, type: FixableIssue['asset']['type'] = 'repository') => ({ id, name, type });
const issue = (o: Partial<FixableIssue> & Pick<FixableIssue, 'asset'>, ruleId = 'rule', details: Record<string, unknown> = {}): FixableIssue => ({
  key: 'single:x',
  projects: [],
  kind: 'code',
  severity: 'medium',
  title: 'A title',
  knownExploited: false,
  upgradeTo: null,
  findings: [{ ruleId, details }],
  ...o,
});
const dep = (a: FixableIssue['asset'], pkg: string, upgradeTo: string | null, ecosystem = 'npm', o: Partial<FixableIssue> = {}) =>
  issue({ asset: a, kind: 'dependency', key: `dependency:lock:${pkg}`, upgradeTo, ...o }, 'CVE-1', { package: pkg, ecosystem });

describe('groupFixes', () => {
  it('makes one upgrade of a package in many repositories, across npm-family lockfiles', () => {
    const [fix, ...rest] = groupFixes([
      dep(asset(1, 'acme/a'), 'next', '14.2.25', 'npm', { projects: [{ id: 1, name: 'Shop' }] }),
      dep(asset(2, 'acme/b'), 'next', '14.2.25', 'pnpm', { severity: 'critical', knownExploited: true, projects: [{ id: 2, name: 'Admin' }] }),
    ]);
    expect(rest).toEqual([]);
    expect(fix).toMatchObject({ title: 'Upgrade next to 14.2.25', severity: 'critical', knownExploited: true });
    expect(fix.assets.map((a) => a.id)).toEqual([1, 2]);
    expect(fix.projects.map((p) => p.name)).toEqual(['Admin', 'Shop']);
  });

  it('names no version when assets need different ones, and keeps ecosystems and unfixed packages apart', () => {
    const titles = groupFixes([
      dep(asset(1, 'a'), 'next', '13.5.9'),
      dep(asset(2, 'b'), 'next', '14.2.25'),
      dep(asset(1, 'a'), 'requests', '2.32.4', 'pip'),
      dep(asset(1, 'a'), 'requests', '2.88.2', 'npm'),
      dep(asset(1, 'a'), 'ip', null),
    ]).map((f) => f.title);
    expect(titles.sort()).toEqual(['Decide on ip: no fixed version yet', 'Upgrade next', 'Upgrade requests to 2.32.4', 'Upgrade requests to 2.88.2']);
  });

  it('turns every vulnerable package on servers into one update to install', () => {
    const web = asset(1, 'web-1', 'host');
    const fixes = groupFixes([
      dep(web, 'openssl', '3.0.2-1', 'ubuntu'),
      dep(web, 'perl', null, 'ubuntu'),
      dep(asset(2, 'web-2', 'host'), 'openssl', '3.0.2-1', 'ubuntu'),
      issue({ asset: web, kind: 'host', key: 'single:host:security-updates' }, 'host:security-updates'),
    ]);
    expect(fixes).toHaveLength(1);
    expect(fixes[0]).toMatchObject({ title: 'Install OS updates' });
    expect(fixes[0].assets).toHaveLength(2);
    expect(fixes[0].issues).toHaveLength(4);
  });

  it('says what to do in words that hold for every asset', () => {
    const host = (key: string, title: string) => issue({ asset: asset(1, 'web-1', 'host'), kind: 'host', key: `single:host:${key}`, title }, `host:${key.split(':')[0]}`);
    const site = (rule: string, title: string) => issue({ asset: asset(2, 'acme.com', 'domain'), kind: 'web', key: `single:${rule}`, title }, rule);
    const titles = groupFixes([
      host('ssh:root-password', 'Root can log in over SSH with a password'),
      host('ssh:passwords', 'SSH accepts passwords'),
      host('exposed:6379', 'Redis accepts connections from the network on port 6379'),
      site('headers.csp', 'No Content-Security-Policy header on acme.com'),
      site('jenkins.exposed', 'Jenkins login is publicly reachable on acme.com'),
      site('leak.stripe-key', 'Stripe secret key in JavaScript shipped to visitors'),
    ]).map((f) => f.title);
    expect(titles.sort()).toEqual([
      'Add a Content-Security-Policy header',
      'Close Redis to the network (port 6379)',
      'Jenkins login is publicly reachable',
      'Rotate the Stripe secret key exposed in your site’s JavaScript',
      'Turn off SSH password logins',
    ]);
  });

  it('puts exploited first, then severity, then what covers the most assets', () => {
    const order = groupFixes([
      dep(asset(1, 'a'), 'one', '1', 'npm', { severity: 'critical' }),
      dep(asset(1, 'a'), 'two', '1', 'npm', { severity: 'critical' }),
      dep(asset(2, 'b'), 'two', '1', 'npm', { severity: 'low' }),
      dep(asset(1, 'a'), 'kev', '1', 'npm', { severity: 'medium', knownExploited: true }),
    ]).map((f) => f.title);
    expect(order).toEqual(['Upgrade kev to 1', 'Upgrade two to 1', 'Upgrade one to 1']);
  });
});
