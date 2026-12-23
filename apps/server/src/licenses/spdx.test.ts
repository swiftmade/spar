import { describe, expect, it } from 'vitest';
import { copyleftOf } from './spdx.js';

describe('copyleftOf', () => {
  it.each([
    [['MIT'], 'npm', null],
    [['AGPL-3.0'], 'npm', 'network'],
    [['AGPL-3.0-or-later'], 'npm', 'network'],
    [['SSPL-1.0'], 'npm', 'network'],
    [['GPL-3.0-only'], 'PyPI', 'distribution'],
    [['GPL-2.0+'], 'PyPI', 'distribution'],
    [['LGPL-3.0-only'], 'npm', null],
    [['MPL-2.0'], 'npm', null],
    [['(MIT OR GPL-3.0-only)'], 'npm', null], // a choice: take MIT
    [['(MIT AND GPL-3.0-only)'], 'npm', 'distribution'],
    [['GPL-2.0-only WITH Classpath-exception-2.0'], 'Maven', null],
    [['GPL-2.0-with-classpath-exception'], 'Maven', null],
    [['LGPL-2.1-only', 'GPL-3.0-or-later'], null, null], // Composer: a list is a choice
    [['MIT', 'GPL-3.0-only'], 'Go', 'distribution'], // Go: license files side by side, all apply
    [['The GNU General Public License, v2 with FOSS exception'], 'Maven', null],
    [['GPLv3'], 'PyPI', 'distribution'],
    [['GNU Affero General Public License'], 'PyPI', 'network'],
    [['SEE LICENSE IN LICENSE.md'], 'npm', null],
    [[], 'npm', null],
  ] as const)('%j in %s: %s', (licenses, ecosystem, expected) => {
    expect(copyleftOf([...licenses], ecosystem)).toBe(expected);
  });
});
