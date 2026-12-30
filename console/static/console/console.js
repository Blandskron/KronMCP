/* Comportamiento mínimo de la consola sin código en línea (SECURITY.md, A-19). */
(function () {
  "use strict";

  var STORAGE_KEY = "kronmcp-theme";
  var THEMES = ["system", "light", "dark"];
  var LABELS = {
    system: "Tema: sistema",
    light: "Tema: claro",
    dark: "Tema: oscuro",
  };

  function readTheme() {
    try {
      var saved = window.localStorage.getItem(STORAGE_KEY);
      if (THEMES.indexOf(saved) !== -1) {
        return saved;
      }
    } catch (_err) {
      // Sin almacenamiento local disponible.
    }
    return "system";
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    var button = document.querySelector("[data-theme-toggle]");
    if (button) {
      button.textContent = LABELS[theme] || LABELS.system;
      button.setAttribute("aria-pressed", theme === "dark" ? "true" : "false");
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    var current = readTheme();
    applyTheme(current);

    var toggle = document.querySelector("[data-theme-toggle]");
    if (toggle) {
      toggle.addEventListener("click", function () {
        var nextIndex = (THEMES.indexOf(current) + 1) % THEMES.length;
        current = THEMES[nextIndex];
        try {
          window.localStorage.setItem(STORAGE_KEY, current);
        } catch (_err) {
          // Ignorado en modo privado estricto.
        }
        applyTheme(current);
      });
    }

    var invalid = document.querySelector("[aria-invalid='true']");
    if (invalid && typeof invalid.focus === "function") {
      invalid.focus();
    }
  });
})();
