/**
 * Lists the open source software inside spar's image, with its license texts: for the page in Settings and as a
 * text file. Fails when something has no license or one that is not allowed below, so that none slips in.
 *
 *   node scripts/open-source.mjs [--go <folder of name@version/LICENSE>] [--out file.json] [--text file.txt]
 */
import { existsSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const ALLOWED = new Set(['MIT', 'ISC', '0BSD', 'BSD-2-Clause', 'BSD-3-Clause', 'Apache-2.0', 'BlueOak-1.0.0', 'Unlicense', 'CC0-1.0', 'CC-BY-3.0', 'OFL-1.1']);
const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const { values: args } = parseArgs({ options: { go: { type: 'string' }, out: { type: 'string', default: join(root, 'apps/server/open-source.json') }, text: { type: 'string' } } });

const textIn = (dir) =>
  readdirSync(dir)
    .filter((f) => /^(licen[sc]e|copying|notice|unlicense)/i.test(f) && statSync(join(dir, f)).isFile())
    .sort()
    .map((f) => readFileSync(join(dir, f), 'utf8').trim())
    .join('\n\n') || null;

/** Everything the apps need when running, followed from package to package as Node would find it. */
function npmPackages() {
  const found = new Map();
  const visit = (dir) => {
    const p = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
    const id = `${p.name}@${p.version}`;
    if (found.has(id)) return;
    if (!p.name.startsWith('@spar/')) {
      const license = typeof p.license === 'string' ? p.license : (p.license?.type ?? p.licenses?.map((l) => l.type).join(' OR ') ?? null);
      const repo = (typeof p.repository === 'string' ? p.repository : p.repository?.url)?.replace(/^git\+/, '').replace(/^git:\/\//, 'https://').replace(/^(github:)?([\w.-]+\/[\w.-]+)$/, 'https://github.com/$2').replace(/\.git$/, '');
      const url = [p.homepage, repo].find((u) => /^https?:\/\//.test(u ?? '')) ?? `https://www.npmjs.com/package/${p.name}`;
      found.set(id, { name: p.name, version: p.version, license, url, text: textIn(dir) });
    }
    for (const name of Object.keys({ ...p.dependencies, ...p.optionalDependencies, ...p.peerDependencies })) {
      for (let at = dir; at !== dirname(at); at = dirname(at)) {
        const candidate = join(at, 'node_modules', name);
        if (!existsSync(join(candidate, 'package.json'))) continue;
        visit(realpathSync(candidate));
        break;
      }
    }
  };
  for (const app of ['server', 'web']) visit(join(root, 'apps', app));
  return [...found.values()];
}

/** The libraries inside spar-scan. Go has no license field, so the text decides. */
function goModules(folder) {
  const out = [];
  const walk = (dir, path) => {
    const at = /^(.+)@v?([^@/]+)$/.exec(path);
    if (at) {
      const text = textIn(dir);
      const license = /Apache License/.test(text) ? 'Apache-2.0' : /Permission is hereby granted, free of charge/.test(text) ? 'MIT' : /Redistribution and use in source/.test(text) ? (/Neither the name/.test(text) ? 'BSD-3-Clause' : 'BSD-2-Clause') : null;
      out.push({ name: at[1] === 'go' ? 'Go' : at[1], version: at[2], license, url: at[1] === 'go' ? 'https://go.dev' : `https://pkg.go.dev/${at[1]}`, text });
      return;
    }
    for (const f of readdirSync(dir, { withFileTypes: true })) if (f.isDirectory()) walk(join(dir, f.name), path ? `${path}/${f.name}` : f.name);
  };
  walk(folder, '');
  return out;
}

const isAllowed = (license) => {
  const names = (license ?? '').replace(/[()]/g, '');
  return names !== '' && names.split(/ OR /i).some((option) => option.split(/ AND /i).every((l) => ALLOWED.has(l.trim())));
};
const packages = [...npmPackages(), ...(args.go ? goModules(args.go) : [])].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
const refused = packages.filter((p) => !isAllowed(p.license));
if (refused.length) {
  console.error(`Not allowed in spar (see ALLOWED in scripts/open-source.mjs):\n${refused.map((p) => `  ${p.name}@${p.version}: ${p.license ?? 'no license'}`).join('\n')}`);
  process.exit(1);
}

writeFileSync(args.out, JSON.stringify(packages));
if (args.text) {
  const line = '-'.repeat(80);
  writeFileSync(args.text, `Open source software in spar, and its licenses.\nNode.js and the Debian packages of the base image have theirs in /usr/local/LICENSE and /usr/share/doc.\n\n${packages.map((p) => `${line}\n${p.name} ${p.version}\n${p.license}\n${p.url}\n\n${p.text ?? 'The package comes without the text of its license.'}\n`).join('\n')}`);
}
console.log(`${packages.length} packages, ${packages.filter((p) => !p.text).length} without a license text: ${packages.filter((p) => !p.text).map((p) => p.name).join(', ')}`);
