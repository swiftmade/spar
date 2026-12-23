import { posix } from 'node:path';

export interface Update {
  package: string;
  installed: string;
  to: string;
  /** trivy's lockfile type: npm, composer… */
  type: string;
  file: string | null;
}

/** What updates these packages within their current major version. Types without one clear command are left out. */
const COMMANDS: Record<string, (u: Update[]) => string> = {
  npm: () => 'npm audit fix',
  pnpm: (u) => `pnpm update --depth Infinity ${names(u)}`,
  composer: (u) => `composer update ${names(u)} --with-all-dependencies`,
  bundler: (u) => `bundle update ${names(u)} --conservative`,
  poetry: (u) => `poetry update ${names(u)}`,
  pipenv: (u) => `pipenv update ${names(u)}`,
  uv: (u) => `uv lock ${unique(u.map((x) => `--upgrade-package ${x.package}`))}`,
  cargo: (u) => `cargo update ${unique(u.map((x) => `-p ${x.package}@${x.installed}`))}`,
  gomod: (u) => `go get ${unique(u.map((x) => `${x.package}@v${x.to.replace(/^v/, '')}`))} && go mod tidy`,
};

const unique = (parts: string[]) => [...new Set(parts)].join(' ');
const names = (u: Update[]) => unique(u.map((x) => x.package));

/** These come from lockfiles, so from whoever can open a pull request, and end up pasted into a terminal. */
const SAFE = /^(?!-)[\w@./+~-]+$/;

/** The command for one lockfile's updates, run from the repository's root; null when there is none to give. */
export function updateCommand(updates: Update[]): string | null {
  const [{ type, file }] = updates;
  const dir = posix.dirname(file ?? '');
  const command = COMMANDS[type];
  if (!command || ![dir, ...updates.flatMap((u) => [u.package, u.installed, u.to])].every((s) => SAFE.test(s))) return null;
  return dir === '.' ? command(updates) : `(cd ${dir} && ${command(updates)})`;
}
