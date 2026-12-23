import { createHmac, createVerify, generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { hashPassword, verifyPassword } from './auth/password.js';
import { loadConfig } from './config.js';
import { SecretBox } from './crypto/secret-box.js';
import { appJwt, verifyWebhookSignature } from './github/github-api.js';
import type { GitHubAppService } from './github/github-app.service.js';
import { PollSchedule } from './github/poll-schedule.js';

describe('SecretBox', () => {
  const box = new SecretBox('a'.repeat(32));

  it('round-trips and never stores the plaintext', () => {
    const sealed = box.encrypt('sk-ant-secret');
    expect(sealed).not.toContain('sk-ant');
    expect(box.decrypt(sealed)).toBe('sk-ant-secret');
    expect(box.encrypt('same')).not.toBe(box.encrypt('same'));
  });

  it('refuses to decrypt with a different SPAR_SECRET_KEY or tampered data', () => {
    const sealed = box.encrypt('value');
    expect(() => new SecretBox('b'.repeat(32)).decrypt(sealed)).toThrow(/SPAR_SECRET_KEY/);
    const tampered = sealed.slice(0, -4) + (sealed.endsWith('AAAA') ? 'BBBB' : 'AAAA');
    expect(() => box.decrypt(tampered)).toThrow();
  });
});

describe('passwords', () => {
  it('verifies the right password only', async () => {
    const stored = await hashPassword('correct horse');
    expect(await verifyPassword('correct horse', stored)).toBe(true);
    expect(await verifyPassword('wrong horse', stored)).toBe(false);
    expect(await verifyPassword('x', 'garbage')).toBe(false);
  });
});

describe('config', () => {
  const base = { SPAR_URL: 'https://spar.acme.com/', SPAR_SECRET_KEY: 'k'.repeat(32) };

  it('polls every 5 minutes without working webhooks, and only hourly as a safety net with them', () => {
    const config = loadConfig(base);
    const at = (webhooks: boolean) => {
      const schedule = new PollSchedule(config, { webhooksActive: () => webhooks } as GitHubAppService);
      return [0, 300_000, 600_000, 3_600_000].map((t) => schedule.due(1e12 + t));
    };
    expect(at(false)).toEqual([true, true, true, true]);
    expect(at(true)).toEqual([true, false, false, true]);
  });

  it('applies defaults and normalises SPAR_URL', () => {
    const c = loadConfig(base);
    expect(c.actionRef).toBe('swiftmade/spar-action@v1');
    expect(c).toMatchObject({ url: 'https://spar.acme.com', publiclyReachable: true, secureCookies: true, port: 3000 });
  });

  it('guesses whether GitHub can reach SPAR_URL, unless told', () => {
    const reachable = (url: string, extra = {}) => loadConfig({ ...base, SPAR_URL: url, ...extra }).publiclyReachable;
    for (const url of ['http://localhost:3000', 'http://192.168.1.10', 'http://10.0.0.5:3000', 'http://172.20.1.1', 'http://spar', 'https://spar.internal', 'http://[::1]:3000']) {
      expect(reachable(url), url).toBe(false);
    }
    for (const url of ['https://spar.acme.com', 'http://172.32.0.1', 'https://203.0.113.7']) expect(reachable(url), url).toBe(true);
    expect(reachable('http://10.0.0.5', { SPAR_WEBHOOKS: 'on' })).toBe(true);
    expect(reachable('https://spar.acme.com', { SPAR_WEBHOOKS: 'off' })).toBe(false);
  });

  it('treats an empty variable as unset', () => {
    expect(loadConfig({ ...base, SPAR_SETUP_TOKEN: '', PORT: '' })).toMatchObject({ setupToken: undefined, port: 3000 });
  });

  it('lists every problem at once', () => {
    expect(() => loadConfig({ SPAR_URL: 'ftp://x', SPAR_SECRET_KEY: 'short' })).toThrow(/SPAR_URL[\s\S]*SPAR_SECRET_KEY/);
  });
});

describe('GitHub auth helpers', () => {
  it('signs an App JWT GitHub can verify', () => {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
    const jwt = appJwt(7, pem, 1_700_000_000_000);
    const [h, p, s] = jwt.split('.');
    expect(createVerify('RSA-SHA256').update(`${h}.${p}`).verify(publicKey, s, 'base64url')).toBe(true);
    const payload = JSON.parse(Buffer.from(p, 'base64url').toString());
    expect(payload).toEqual({ iat: 1_699_999_940, exp: 1_699_999_940 + 540, iss: '7' });
  });

  it('checks webhook signatures', () => {
    const body = Buffer.from('{"a":1}');
    const signed = 'sha256=' + createHmac('sha256', 'secret').update(body).digest('hex');
    expect(verifyWebhookSignature('secret', body, signed)).toBe(true);
    expect(verifyWebhookSignature('other secret', body, signed)).toBe(false);
    expect(verifyWebhookSignature('secret', Buffer.from('{"a":2}'), signed)).toBe(false);
    expect(verifyWebhookSignature('secret', body, undefined)).toBe(false);
  });
});

import { cvss3Score } from './advisories/cvss.js';

describe('cvss3Score', () => {
  it('matches the scores FIRST’s calculator gives', () => {
    expect(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe(9.8);
    expect(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H')).toBe(7.2); // lodash CVE-2021-23337
    expect(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N')).toBe(6.1);
    expect(cvss3Score('CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N')).toBe(0);
    expect(cvss3Score('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBeNull();
    expect(cvss3Score('CVSS:3.1/AV:X/AC:L')).toBeNull();
  });
});

import { withoutPackagePrefix } from './scans/grouping.js';

describe('withoutPackagePrefix', () => {
  it('drops package names an advisory title repeats, and nothing else', () => {
    expect(withoutPackagePrefix('dpkg: dpkg: Arbitrary file modification', 'dpkg')).toBe('Arbitrary file modification');
    expect(withoutPackagePrefix('shadow-utils: shadow-utils: LPE via AccountsService', 'shadow')).toBe('LPE via AccountsService');
    expect(withoutPackagePrefix('glibc: static setuid binary', 'glibc', ['libc6', 'libc-bin'])).toBe('static setuid binary');
    expect(withoutPackagePrefix('Command Injection in lodash', 'lodash')).toBe('Command Injection in lodash');
    expect(withoutPackagePrefix('openssl: Timing side channel', 'lodash')).toBe('openssl: Timing side channel');
    expect(withoutPackagePrefix('lodash:', 'lodash')).toBe('lodash:');
  });
});
