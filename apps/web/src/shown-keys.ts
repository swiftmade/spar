/**
 * Agent keys of servers added (or re-keyed) in this browser tab. spar keeps only a key's hash, so the
 * install command with the key can be shown once: right after it is made, until the page is reloaded.
 */
export const freshKeys = new Map<number, { key: string; server: string }>();
