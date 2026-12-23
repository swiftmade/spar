/** Light, dark, or whatever the system uses. A choice of this browser, not of the account. */
export type Theme = 'system' | 'light' | 'dark';

const KEY = 'spar-theme'; // index.html reads it too, before the first paint

export function currentTheme(): Theme {
  const saved = localStorage.getItem(KEY);
  return saved === 'light' || saved === 'dark' ? saved : 'system';
}

export function setTheme(theme: Theme): void {
  if (theme === 'system') {
    localStorage.removeItem(KEY);
    delete document.documentElement.dataset.theme;
  } else {
    localStorage.setItem(KEY, theme);
    document.documentElement.dataset.theme = theme;
  }
}
