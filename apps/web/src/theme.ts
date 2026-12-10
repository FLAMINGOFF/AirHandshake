import { useEffect, useState } from "react";

export type Theme = "light" | "dark";

const storageKey = "airhandshake-theme";
const darkQuery = "(prefers-color-scheme: dark)";

export function storedTheme(): Theme | null {
  try {
    const value = localStorage.getItem(storageKey);
    return value === "light" || value === "dark" ? value : null;
  } catch {
    return null;
  }
}

function systemTheme(): Theme {
  return window.matchMedia(darkQuery).matches ? "dark" : "light";
}

/** A stored choice overrides the system preference; without one the page follows the system. */
export function applyTheme(theme: Theme | null) {
  const root = document.documentElement;
  if (theme) root.dataset.theme = theme;
  else delete root.dataset.theme;
}

export function useTheme(): [Theme, () => void] {
  const [stored, setStored] = useState(storedTheme);
  const [system, setSystem] = useState(systemTheme);

  useEffect(() => {
    const query = window.matchMedia(darkQuery);
    const update = () => setSystem(query.matches ? "dark" : "light");
    query.addEventListener("change", update);
    return () => query.removeEventListener("change", update);
  }, []);

  const theme = stored ?? system;
  function toggle() {
    const next: Theme = theme === "dark" ? "light" : "dark";
    // Choosing the system's own theme drops the override, so later system changes apply again.
    const override = next === system ? null : next;
    try {
      if (override) localStorage.setItem(storageKey, override);
      else localStorage.removeItem(storageKey);
    } catch {
      // Storage can be unavailable; the choice then lasts for this page only.
    }
    applyTheme(override);
    setStored(override);
  }
  return [theme, toggle];
}
