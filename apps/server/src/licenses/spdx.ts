import parse from 'spdx-expression-parse';

/**
 * What using a package can oblige you to do with your own source code. network: also when people only use your
 * software over a network (AGPL). distribution: when you hand your software to others (GPL). Weaker licenses
 * (LGPL, MPL) and GPL with a linking exception ask nothing of the code that uses the package, so they are null.
 */
export type Copyleft = 'network' | 'distribution' | null;

const RANK = (c: Copyleft) => (c === 'network' ? 2 : c === 'distribution' ? 1 : 0);
const weaker = (a: Copyleft, b: Copyleft) => (RANK(a) <= RANK(b) ? a : b);
const stronger = (a: Copyleft, b: Copyleft) => (RANK(a) >= RANK(b) ? a : b);

type Node = ReturnType<typeof parse>;

function ofNode(node: Node): Copyleft {
  if ('conjunction' in node) return (node.conjunction === 'or' ? weaker : stronger)(ofNode(node.left), ofNode(node.right));
  if (/^(AGPL|SSPL|OSL)-/.test(node.license)) return 'network';
  if (/^GPL-/.test(node.license)) return node.exception || /-with-/.test(node.license) ? null : 'distribution';
  return null;
}

export function parseSpdx(license: string): Node | null {
  try {
    return parse(license);
  } catch {
    return null;
  }
}

/** For what is not SPDX: "The GNU General Public License, v2 with FOSS exception", "GPLv3". */
function ofText(text: string): Copyleft {
  if (/affero|\bagpl/i.test(text)) return 'network';
  if (/exception|lesser|library general|\blgpl/i.test(text)) return null;
  return /gnu general public|\bgpl/i.test(text) ? 'distribution' : null;
}

/**
 * The obligation a package's licenses add up to. Several licenses are a choice in npm, Composer and the like, so
 * the mildest counts; in Go they are the license files found in one module, so all of them apply.
 */
export function copyleftOf(licenses: string[], ecosystem: string | null): Copyleft {
  const each = licenses.map((l) => {
    const node = parseSpdx(l);
    return node ? ofNode(node) : ofText(l);
  });
  return each.length ? each.reduce(ecosystem === 'Go' ? stronger : weaker) : null;
}

export const licenseText = (licenses: string[], ecosystem: string | null) => licenses.join(ecosystem === 'Go' ? ' and ' : ' or ');
