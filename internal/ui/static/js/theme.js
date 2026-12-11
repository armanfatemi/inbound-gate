// Applies the saved theme before the page paints, so there is no flash.
// Loaded as a classic script; the CSP forbids inline scripts.
(function () {
  try {
    var t = window.localStorage.getItem("gate.theme");
    if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
  } catch (e) { /* storage disabled: follow the OS */ }
})();
