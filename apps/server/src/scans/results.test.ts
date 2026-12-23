import { strToU8, zipSync } from 'fflate';
import { describe, expect, it } from 'vitest';
import { compareVersions, upgradeTarget } from './grouping.js';
import { parseArtifact } from './results.js';

const manifest = (status: Record<string, string>) =>
  strToU8(JSON.stringify({ schema: 1, tools: Object.fromEntries(Object.entries(status).map(([t, s]) => [t, { version: '1', status: s }])) }));
const ok = { trivy: 'ok', opengrep: 'ok', gitleaks: 'ok' };
const empty = { 'trivy.json': strToU8('{"Results":null}'), 'opengrep.json': strToU8('{"results":[]}'), 'gitleaks.json': strToU8('[]') };

describe('parseArtifact', () => {
  it('needs a manifest it understands', () => {
    expect(() => parseArtifact(zipSync({ ...empty }))).toThrow(/manifest/);
    expect(() => parseArtifact(zipSync({ 'manifest.json': strToU8('{"schema":2}') }))).toThrow();
  });

  it('treats a scanner without a report as failed, so its findings are not closed', () => {
    const r = parseArtifact(zipSync({ 'manifest.json': manifest(ok), 'trivy.json': empty['trivy.json'], 'gitleaks.json': empty['gitleaks.json'] }));
    expect(r).toMatchObject({ completed: ['trivy', 'gitleaks'], failed: ['opengrep'], findings: [] });
  });

  it('rejects a report that does not match the scanner’s format', () => {
    expect(() => parseArtifact(zipSync({ 'manifest.json': manifest(ok), ...empty, 'gitleaks.json': strToU8('[{"RuleID":"x","File":"a","Secret":"hunter2"}]') }))).toThrow();
  });

  it('refuses archives that unpack to more than 100 MB', () => {
    const big = new Uint8Array(101 * 1024 * 1024); // zeros: compresses to almost nothing
    expect(() => parseArtifact(zipSync({ 'manifest.json': manifest(ok), ...empty, 'padding.json': big }))).toThrow(/100 MB/);
  });

  it('gives code findings a fingerprint that survives moving lines and whitespace changes', () => {
    const report = (line: number, code: string) =>
      strToU8(JSON.stringify({ results: [{ check_id: 'r', path: 'a.js', start: { line }, extra: { message: 'Bad. More.', severity: 'ERROR', lines: code } }] }));
    const at = (line: number, code: string) => parseArtifact(zipSync({ 'manifest.json': manifest(ok), ...empty, 'opengrep.json': report(line, code) })).findings[0];
    expect(at(3, 'eval(x)').fingerprint).toBe(at(30, '  eval(x)\n').fingerprint);
    expect(at(3, 'eval(x)').fingerprint).not.toBe(at(3, 'eval(y)').fingerprint);
    expect(at(3, 'eval(x)')).toMatchObject({ title: 'Bad.', severity: 'high' });
  });
});

describe('upgradeTarget', () => {
  it('compares versions numerically', () => {
    expect(compareVersions('1.10.0', '1.9.3')).toBeGreaterThan(0);
    expect(compareVersions('v2.0', '2.0.0')).toBe(0);
  });

  it('picks the lowest version that fixes every vulnerability', () => {
    expect(upgradeTarget('4.17.20', ['4.17.21', '4.17.19', '4.17.21'])).toBe('4.17.21');
    expect(upgradeTarget('1.2.0', ['1.2.6', '1.2.3'])).toBe('1.2.6');
  });

  it('uses the fix on the installed release line when several are listed', () => {
    expect(upgradeTarget('3.0.5', ['2.0.4, 3.0.8, 4.0.1'])).toBe('3.0.8');
  });

  it('settles on a version that fixes every CVE, even across release lines', () => {
    // CVE-A is fixed on two lines, CVE-B only on 2.13: moving to 2.13 means CVE-A needs its 2.13 fix.
    expect(upgradeTarget('2.12.5', ['2.12.7.1, 2.13.4.2', '2.13.4'])).toBe('2.13.4.2');
  });

  it('stays on the installed line once it is past a fix there', () => {
    expect(upgradeTarget('3.3.12', ['3.3.16, 5.1.16', '3.3.18, 5.1.6'])).toBe('3.3.18');
    expect(upgradeTarget('3.1.0', ['2.4.8, 3.1.9, 4.2.3', '4.0.1, 3.1.3, 2.4.2', '3.1.1, 2.4.1'])).toBe('3.1.9');
    // 4.4.1 is a backport for an older line than the installed one, so it fixes nothing here.
    expect(upgradeTarget('4.5.0', ['4.4.1, 5.0.1', '4.6.0'])).toBe('5.0.1');
  });

  it('has no target while any vulnerability is unfixed', () => {
    expect(upgradeTarget('1.0.0', ['1.0.1', null])).toBeNull();
  });

  it('knows which packages are for development, how each gets in, and where it is imported', () => {
    const p = (id: string, x: object = {}) => ({ ID: `${id}@1`, Name: id, Version: '1', Relationship: 'indirect', ...x });
    const trivy = {
      Results: [
        {
          Target: 'package-lock.json',
          Type: 'npm',
          Packages: [
            p('app', { Relationship: 'direct', DependsOn: ['mid@1', 'deep@1'] }),
            p('other', { Relationship: 'direct', DependsOn: ['mid@1'] }),
            p('mid', { DependsOn: ['deep@1', 'loop@1'] }),
            p('loop', { DependsOn: ['mid@1'] }),
            p('deep'),
            p('tool', { Relationship: 'direct', Dev: true }),
          ],
          Vulnerabilities: [{ VulnerabilityID: 'CVE-1', PkgName: 'tool', InstalledVersion: '1', Severity: 'HIGH' }],
        },
        { Target: 'composer.lock', Type: 'composer', Packages: [p('x/y')] },
      ],
    };
    const usage = { schema: 1, types: ['npm'], packages: [{ type: 'npm', name: 'app', total: 30, places: [{ file: 'src/a.ts', line: 3 }] }] };
    const r = parseArtifact(zipSync({ 'manifest.json': manifest(ok), ...empty, 'trivy.json': strToU8(JSON.stringify(trivy)), 'usage.json': strToU8(JSON.stringify(usage)) }));
    const of = (name: string) => r.inventory!.find((x) => x.name === name)!;
    const names = (name: string) => of(name).via?.map((path) => path.map((n) => n.name).join('>'));
    expect(names('deep')).toEqual(['app>deep', 'other>mid>deep']);
    expect(names('loop')).toEqual(['app>mid>loop', 'other>mid>loop']);
    expect(of('app')).toMatchObject({ dev: false, via: null, usedIn: { total: 30, places: [{ file: 'src/a.ts', line: 3 }] } });
    expect(of('mid').usedIn).toEqual({ total: 0, places: [] });
    expect(of('x/y').usedIn).toBeNull(); // not looked at
    expect(of('tool').dev).toBe(true);
    expect(r.findings.find((f) => f.vulnerabilityId === 'CVE-1')!.details.dev).toBe(true);
    // An older action sends no usage.json, and a broken one must not lose the scan.
    for (const extra of [{}, { 'usage.json': strToU8('{"types":3}') }]) {
      expect(parseArtifact(zipSync({ 'manifest.json': manifest(ok), ...empty, 'trivy.json': strToU8(JSON.stringify(trivy)), ...(extra as Record<string, Uint8Array>) })).inventory![0].usedIn).toBeNull();
    }
  });
});
