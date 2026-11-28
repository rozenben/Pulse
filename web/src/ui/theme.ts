// Theme preference: "system" follows prefers-color-scheme; "light"/"dark"
// pin the palette via <html data-theme>. Stored per browser.
export type Theme = "system" | "light" | "dark";
const KEY = "pulse.theme";

export function getTheme(): Theme {
  const v = localStorage.getItem(KEY);
  return v === "light" || v === "dark" ? v : "system";
}

export function applyTheme(t: Theme = getTheme()): void {
  const el = document.documentElement;
  if (t === "system") delete el.dataset.theme;
  else el.dataset.theme = t;
}

export function setTheme(t: Theme): void {
  if (t === "system") localStorage.removeItem(KEY);
  else localStorage.setItem(KEY, t);
  applyTheme(t);
}
