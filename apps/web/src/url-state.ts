import { useCallback, useEffect, useState, useSyncExternalStore } from 'react';

/**
 * Filters live in the address, after a "?" in the hash (#/issues?show=fixed&severity=high), so a refresh, the
 * back button and a shared link all keep them. Changing one replaces the history entry: going back leaves the
 * page instead of undoing filters one by one.
 */
const CHANGED = 'spar:url-state';

export const hashPath = () => location.hash.split('?')[0];
const params = () => new URLSearchParams(location.hash.split('?')[1] ?? '');

function subscribe(onChange: () => void) {
  window.addEventListener('hashchange', onChange);
  window.addEventListener(CHANGED, onChange);
  return () => {
    window.removeEventListener('hashchange', onChange);
    window.removeEventListener(CHANGED, onChange);
  };
}

/** One value kept in the address, left out of it while it is `initial`. */
export function useUrlState(name: string, initial = ''): [string, (value: string) => void] {
  const value = useSyncExternalStore(subscribe, () => params().get(name) ?? initial);
  const set = useCallback(
    (next: string) => {
      const all = params();
      if (next === initial) all.delete(name);
      else all.set(name, next);
      const query = all.toString();
      history.replaceState(null, '', `${location.pathname}${location.search}${hashPath() || '#/'}${query && `?${query}`}`);
      window.dispatchEvent(new Event(CHANGED));
    },
    [name, initial],
  );
  return [value, set];
}

/** For a search box: filters on every key, but the address follows when typing pauses (browsers limit how often it may change). */
export function useUrlSearch(name = 'q'): [string, (value: string) => void] {
  const [saved, save] = useUrlState(name);
  const [text, setText] = useState(saved);
  useEffect(() => setText(saved), [saved]);
  useEffect(() => {
    if (text === saved) return;
    const timer = setTimeout(() => save(text), 300);
    return () => clearTimeout(timer);
  }, [text, saved, save]);
  return [text, setText];
}
