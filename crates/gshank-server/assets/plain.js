// Greenshank's plain look: light or dark before the page paints (the saved choice, else the
// system's), and the theme switch. Loaded in <head> without defer; a theme kit replaces it.
(function () {
  var KEY = 'greenshank-theme';
  var d = document.documentElement;
  function saved() { try { return window.localStorage.getItem(KEY); } catch (e) { return null; } }
  function set(mode) {
    d.setAttribute('data-theme', mode);
    var b = document.querySelector('[data-house-theme-toggle]');
    if (b) b.setAttribute('aria-label', mode === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
  }
  var s = saved();
  set(s === 'dark' || s === 'light' ? s : (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));
  document.addEventListener('DOMContentLoaded', function () {
    set(d.getAttribute('data-theme'));
    var b = document.querySelector('[data-house-theme-toggle]');
    if (!b) return;
    b.addEventListener('click', function () {
      var next = d.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      set(next);
      try { window.localStorage.setItem(KEY, next); } catch (e) {}
    });
  });
})();
