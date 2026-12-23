/**
 * trivy's package types and the OSV ecosystem each belongs to. Types missing here (OS packages, CocoaPods,
 * Conda…) keep trivy's own matching.
 */
const OSV_ECOSYSTEM: Record<string, string> = {
  npm: 'npm', yarn: 'npm', pnpm: 'npm', bun: 'npm', 'node-pkg': 'npm',
  pip: 'PyPI', pipenv: 'PyPI', poetry: 'PyPI', uv: 'PyPI', 'python-pkg': 'PyPI',
  gomod: 'Go', gobinary: 'Go',
  composer: 'Packagist', 'composer-vendor': 'Packagist',
  cargo: 'crates.io', 'rust-binary': 'crates.io',
  bundler: 'RubyGems', gemspec: 'RubyGems',
  jar: 'Maven', pom: 'Maven', gradle: 'Maven', sbt: 'Maven',
  nuget: 'NuGet', 'dotnet-core': 'NuGet', 'packages-props': 'NuGet',
  pub: 'Pub', hex: 'Hex', 'mix-lock': 'Hex', swift: 'SwiftURL', conan: 'ConanCenter',
};

export const osvEcosystem = (trivyType: string | null | undefined): string | null => (trivyType && OSV_ECOSYSTEM[trivyType]) || null;

/** OSV's Go versions have no "v" prefix; trivy reports them with one. */
export const osvVersion = (ecosystem: string, version: string): string => (ecosystem === 'Go' ? version.replace(/^v/, '') : version);
