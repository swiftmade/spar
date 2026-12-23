import parse from 'spdx-expression-parse';

/**
 * What using a package can oblige you to do with your own source code. network: also when people only use your
 * software over a network (AGPL). distribution: when you hand your software to others (GPL). Weaker licenses
 * (LGPL, MPL) and GPL with a linking exception ask nothing of the code that uses the package, so they are null.
 */
export type Copyleft = 'network' | 'distribution' | null;

type Node = ReturnType<typeof parse>;

export function parseSpdx(license: string): Node | null {
  try {
    return parse(license);
  } catch {
    return null;
  }
}

function copyleftOfId(id: string, exception: boolean): Copyleft {
  if (/^(AGPL|SSPL|OSL)-/.test(id)) return 'network';
  return /^GPL-/.test(id) && !exception && !/-with-/.test(id) ? 'distribution' : null;
}

/** The license something that is not SPDX most likely means: "The GNU General Public License, v2 with FOSS exception", "GPLv3". */
function guess(text: string): string {
  if (/affero|\bagpl/i.test(text)) return 'AGPL-3.0';
  if (/lesser|library general|\blgpl/i.test(text)) return 'LGPL-3.0';
  if (/gnu general public|\bgpl/i.test(text)) return /exception/i.test(text) ? 'GPL-2.0-with-classpath-exception' : 'GPL-3.0';
  return text;
}

/**
 * Combines a verdict on each license into one for the package. Where one may choose (OR), the mildest counts; where
 * all apply (AND), the strictest. Several licenses are a choice in npm, Composer and the like, but in Go they are
 * the license files found in one module, so all of them apply.
 */
export function judge<T>(licenses: string[], ecosystem: string | null, rank: (v: T) => number, none: T, on: (id: string, copyleft: Copyleft) => T): T {
  const milder = (a: T, b: T) => (rank(a) <= rank(b) ? a : b);
  const stricter = (a: T, b: T) => (rank(a) >= rank(b) ? a : b);
  const ofNode = (node: Node): T => {
    if ('conjunction' in node) return (node.conjunction === 'or' ? milder : stricter)(ofNode(node.left), ofNode(node.right));
    return on(node.license, copyleftOfId(node.license, !!node.exception));
  };
  const each = licenses.map((l) => {
    const node = parseSpdx(l);
    if (node) return ofNode(node);
    const id = guess(l);
    return on(id, copyleftOfId(id, false));
  });
  return each.length ? each.reduce(ecosystem === 'Go' ? stricter : milder) : none;
}

/** The obligation a package's licenses add up to. */
export const copyleftOf = (licenses: string[], ecosystem: string | null): Copyleft =>
  judge<Copyleft>(licenses, ecosystem, (c) => (c === 'network' ? 2 : c === 'distribution' ? 1 : 0), null, (_, copyleft) => copyleft);

export const licenseText = (licenses: string[], ecosystem: string | null) => licenses.join(ecosystem === 'Go' ? ' and ' : ' or ');
