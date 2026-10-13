// A strong password for a sign-up form, made where the vault may be locked
// (the browser extension's background). The vault's own generator lives in the
// WebAssembly core; this one is small enough to ship anywhere and follows the
// same rules: the browser's CSPRNG only, every character equally likely
// (rejection sampling — no modulo bias), and at least one of each kind so
// sites that demand "a capital, a number and a symbol" accept it.

const LOWER = "abcdefghijkmnopqrstuvwxyz"; // no l: confused with 1 and I
const UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"; // no I, O
const DIGITS = "23456789"; // no 0, 1
const SYMBOLS = "!#$%&*+-=?@^_";
const ALL = LOWER + UPPER + DIGITS + SYMBOLS;

/** A uniform index below `n`, from the CSPRNG. */
function uniform(n: number): number {
  const limit = Math.floor(0x1_0000_0000 / n) * n;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0]! < limit) return buf[0]! % n;
  }
}

const pick = (set: string) => set[uniform(set.length)]!;

/**
 * A password of `length` characters (16–64; a site's own maximum is
 * respected down to 12). Defaults to 20: about 125 bits.
 */
export function strongPassword(length = 20): string {
  const n = Math.max(12, Math.min(64, Math.floor(length)));
  const chars = [pick(LOWER), pick(UPPER), pick(DIGITS), pick(SYMBOLS)];
  while (chars.length < n) chars.push(pick(ALL));
  // Shuffle (Fisher–Yates) so the guaranteed kinds are not always first.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = uniform(i + 1);
    [chars[i], chars[j]] = [chars[j]!, chars[i]!];
  }
  return chars.join("");
}

/** The length to use for a field: 20, or the field's own maximum if smaller. */
export function lengthFor(maxLength: number): number {
  return maxLength > 0 && maxLength < 20 ? maxLength : 20;
}
