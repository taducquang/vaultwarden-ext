import { DEFAULT_GEN_OPTIONS, type PasswordGenOptions } from './types';

const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const NUMS = '0123456789';
const SYMS = '!@#$%^&*()_+-=[]{};:,.?';
const AMBIGUOUS = /[0O1lI|]/g;

export const WORDLIST = (
  'able acid aged also area army away baby back ball band bank base bath bear beat been beer bell belt best bike bird blow blue boat body bold bone book boom born boss both bowl bulk burn bush busy cake call calm came camp card care case cash cast cell chat chef chip city clay club coal coat code coin cold come cook cool cope copy core cost crew crop dark data date dawn days dead deal dean dear debt deep deer dial diet disk dock does done door dose down draw drew drop drum duck dust duty each earn ease east easy edge else even ever evil exam face fact fail fair fall fame farm fast fate fear feed feel feet fell felt file fill film find fine fire firm fish five flag flat flew flow food foot ford form fort four free from fuel full fund gain game gate gave gear gift girl give glad goal goes gold golf gone good gray grew grid grow gulf hair half hall hand hang hard harm hate have head hear heat held hell help here hero hide high hill hint hire hold hole holy home hope horn host hour huge hung hunt hurt idea inch into iron item jack jazz join jump jury just keen keep kept kick kind king knee knew know lack lady laid lake land lane last late lead leaf lean left lend less life lift like line link lion list live load loan lock logo long look lord lose loss lost love luck made mail main make male many mark mass meal mean meat meet menu mile milk mill mind mine miss mode moon more most move much must name navy near neck need news next nice nine none noon nose note okay once only onto open oral over pace pack page paid pain pair palm park part pass past path peak pick pink pipe plan play plot plug plus poem poet pole poll pool poor port post pull pure push race rain rank rare rate read real rear rely rent rest rice rich ride ring rise risk road rock role roll roof room root rope rose rule rush safe said sail sake sale salt same sand save seat seed seek seem seen self sell send sent ship shop shot show shut sick side sign silk sing site size skin slip slow snow soft soil sold sole some song soon sort soul spot star stay stem step stop such suit sure swim tail take tale talk tall tank tape task team tech tell tend term test text than that them then they thin this thus tide tide till time tiny tone took tool tops tour town tree trip true tube tune turn twin type unit upon used user vast very view vote wage wait wake walk wall want warm wash wave weak wear week well went were west what when whom wide wife wild will wind wine wing wire wise wish with wood word wore work worm wrap yard yeah year your zero zone'
).split(' ');

/** Uniform random integer in [0, max) using rejection sampling (no modulo bias). */
export function randomInt(max: number): number {
  if (max <= 0 || max > 0xffffffff) throw new Error('randomInt: bad max');
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % max;
  }
}

function pick(chars: string): string {
  return chars[randomInt(chars.length)];
}

function shuffle<T>(arr: T[]): T[] {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

export function normalizeGenOptions(o: Partial<PasswordGenOptions> | undefined): PasswordGenOptions {
  const merged = { ...DEFAULT_GEN_OPTIONS, ...(o ?? {}) };
  merged.length = Math.min(128, Math.max(8, Math.round(merged.length)));
  merged.words = Math.min(20, Math.max(3, Math.round(merged.words)));
  return merged;
}

export function generatePassword(options?: Partial<PasswordGenOptions>): string {
  const o = normalizeGenOptions(options);
  if (o.mode === 'passphrase') return generatePassphrase(o);

  const strip = (s: string) => (o.excludeAmbiguous ? s.replace(AMBIGUOUS, '') : s);
  const classes: string[] = [];
  if (o.lowercase) classes.push(strip(LOWER));
  if (o.uppercase) classes.push(strip(UPPER));
  if (o.numbers) classes.push(strip(NUMS));
  if (o.symbols) classes.push(strip(SYMS));
  if (classes.length === 0) classes.push(strip(LOWER));

  const all = classes.join('');
  const chars: string[] = classes.map((c) => pick(c)); // at least one from each class
  while (chars.length < o.length) chars.push(pick(all));
  return shuffle(chars).join('');
}

export function generatePassphrase(options?: Partial<PasswordGenOptions>): string {
  const o = normalizeGenOptions(options);
  const words: string[] = [];
  for (let i = 0; i < o.words; i++) {
    const w = WORDLIST[randomInt(WORDLIST.length)];
    words.push(o.capitalize ? w[0].toUpperCase() + w.slice(1) : w);
  }
  if (o.includeNumber) {
    const idx = randomInt(words.length);
    words[idx] += String(randomInt(10));
  }
  return words.join(o.separator);
}
