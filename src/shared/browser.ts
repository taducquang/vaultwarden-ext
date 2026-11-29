/**
 * Thin cross-browser wrapper. Both Chrome (MV3) and Firefox (MV3) support
 * promise-based APIs on `chrome.*` / `browser.*`; we prefer `browser` when present.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const g = globalThis as any;

export const ext: typeof chrome = (g.browser ?? g.chrome) as typeof chrome;

export const isFirefox: boolean = typeof g.browser !== 'undefined' && typeof g.browser.runtime?.getBrowserInfo === 'function';
