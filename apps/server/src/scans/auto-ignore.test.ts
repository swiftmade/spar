import { describe, expect, it } from 'vitest';
import { autoReason, type Judged } from './auto-ignore.js';

const dep = (x: Partial<Judged> = {}): Judged => ({ kind: 'dependency', severity: 'medium', file: 'package-lock.json', vulnerabilityId: 'CVE-1', details: { fixedVersion: '2' }, ...x });
const repo = { host: false, knownExploited: false, epss: null };

describe('autoReason', () => {
  const secret = (ruleId: string, ...files: string[]) =>
    autoReason(dep({ kind: 'secret', ruleId, file: files[0], details: { locations: files.map((file) => ({ file, line: 1 })) } }), repo);

  it('puts made-up keys aside: in tests, and in documentation when only the shape of the text gave them away', () => {
    expect(secret('stripe-access-token', 'tests/Feature/PaymentTest.php', 'tests/Unit/CardTest.php')).toBe('test');
    expect(secret('generic-api-key', 'tests/Feature/SettingsTest.php')).toBe('test');
    expect(secret('generic-api-key', '.agents/skills/rules/config.md', '.claude/skills/rules/config.md')).toBe('example');
    expect(secret('generic-api-key', '.env.example', 'tests/a.php')).toBe('example');
  });

  it('puts aside what is not worth anyone’s time', () => {
    expect(autoReason(dep({ severity: 'critical', details: { dev: true } }), repo)).toBe('dev');
    expect(autoReason(dep(), { ...repo, epss: 0.0004 })).toBe('unlikely');
    expect(autoReason(dep({ details: {} }), { ...repo, host: true })).toBe('no-fix');
    for (const file of ['src/__tests__/a.ts', 'test/db.py', 'src/a.spec.ts', 'pkg/db_test.go', 'tests/test_x.py']) expect(autoReason(dep({ kind: 'code', file }), repo)).toBe('test');
  });

  it('shows everything it is not sure about', () => {
    expect(autoReason(dep(), repo)).toBeNull(); // no estimate is not a low one
    expect(autoReason(dep(), { ...repo, epss: 0.001 })).toBeNull();
    expect(autoReason(dep({ severity: 'high' }), { ...repo, epss: 0.0001 })).toBeNull();
    expect(autoReason(dep({ details: {} }), repo)).toBeNull(); // no fix yet, but the repository could drop it
    expect(autoReason(dep({ severity: 'critical', details: {} }), { ...repo, host: true })).toBeNull();
    for (const file of ['src/latest/a.ts', 'src/contest.ts', 'src/testimonials.tsx', null]) expect(autoReason(dep({ kind: 'code', file }), repo)).toBeNull();
  });

  it('never hides secrets that could be real, malware, what is being exploited, or what someone moved back', () => {
    expect(secret('aws-access-token', 'test/a.env')).toBeNull();
    expect(secret('slack-webhook-url', 'README.md')).toBeNull();
    expect(secret('stripe-access-token', 'docs/payments.md')).toBeNull();
    expect(secret('generic-api-key', 'app/Models/User.php')).toBeNull();
    expect(secret('generic-api-key', 'tests/UserTest.php', 'config/services.php')).toBeNull();
    expect(secret('generic-api-key', ...Array.from({ length: 20 }, (_, i) => `tests/${i}.php`))).toBeNull();
    expect(autoReason(dep({ vulnerabilityId: 'MAL-2025-1', details: { dev: true } }), repo)).toBeNull();
    expect(autoReason(dep({ details: { dev: true } }), { ...repo, knownExploited: true })).toBeNull();
    expect(autoReason(dep({ details: { dev: true }, keepOpen: true }), repo)).toBeNull();
  });
});
