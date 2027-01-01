// Light / dark theme. ONE setting for the whole platform, not one per app.
//
// Connect used to keep its own `sysible-connect-theme` key — a FOURTH key, and
// not even one of the three the shared script migrates — so choosing dark in
// Connect left the portal, the Controller, SLEP and the rest exactly as they
// were, and choosing dark in any of those left Connect light. Reported as
// "if I choose dark mode on one screen it's different on another".
//
// The setting now lives where every other console keeps it: applied to
// <html data-theme> before first paint by the shared script in index.html, and
// written through window.sysibleTheme.set, which owns the one `sysible-theme`
// key the whole suite reads. index.html carries a one-time migration of the old
// key so nobody loses the theme they had picked.
//
// The CSS in styles.css defines both palettes as tokens off that attribute, so
// nothing else here has to change.

export function initTheme() {
  // Deliberately nothing: index.html applied the theme before this bundle was
  // even fetched. Kept so main.jsx does not have to know that.
}

export function getTheme() {
  return document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark'
}

export function setTheme(t) {
  if (window.sysibleTheme) {
    window.sysibleTheme.set(t)
    return
  }
  // The shared script did not load. Keep the app usable rather than dead; the
  // choice will not persist, which is better than a toggle that does nothing.
  document.documentElement.setAttribute('data-theme', t)
}

export function toggleTheme() {
  const next = getTheme() === 'light' ? 'dark' : 'light'
  setTheme(next)
  return next
}

/** Call back when another tab (or another Sysible console) changes the theme.
 *  The shared script has already repainted <html>; this is how React state
 *  catches up, so the icon cannot disagree with the colours. */
export function onThemeChange(fn) {
  const h = (e) => { if (e.key === 'sysible-theme') fn(getTheme()) }
  window.addEventListener('storage', h)
  return () => window.removeEventListener('storage', h)
}
