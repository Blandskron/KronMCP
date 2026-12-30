/* Sincronización progresiva entre el formulario generado del esquema y el JSON del Playground (T2-08). */
(function () {
  "use strict";

  function parseFieldValue(el) {
    var type = el.getAttribute("data-field-type");
    var raw = el.value;
    if (raw === "") {
      return { present: false, value: null };
    }
    if (type === "string") {
      return { present: true, value: raw };
    }
    if (type === "integer") {
      var intVal = parseInt(raw, 10);
      return Number.isNaN(intVal) ? { present: true, value: raw } : { present: true, value: intVal };
    }
    if (type === "number") {
      var numVal = Number(raw);
      return Number.isNaN(numVal) ? { present: true, value: raw } : { present: true, value: numVal };
    }
    if (type === "boolean") {
      if (raw === "true") {
        return { present: true, value: true };
      }
      if (raw === "false") {
        return { present: true, value: false };
      }
      return { present: false, value: null };
    }
    if (type === "enum" || type === "json") {
      try {
        return { present: true, value: JSON.parse(raw) };
      } catch (_err) {
        return { present: true, value: raw };
      }
    }
    return { present: true, value: raw };
  }

  document.addEventListener("DOMContentLoaded", function () {
    var form = document.querySelector("[data-playground-form]");
    if (!form) {
      return;
    }

    var fields = Array.prototype.slice.call(form.querySelectorAll("[data-schema-field]"));
    var jsonInput = form.querySelector("[data-playground-json]");
    var sourceInput = form.querySelector("[data-input-source]");
    var realBox = form.querySelector("[data-real-warning]");
    var modeRadios = Array.prototype.slice.call(form.querySelectorAll("input[name='mode']"));

    function syncToJson() {
      if (!jsonInput || fields.length === 0) {
        return;
      }
      var obj = {};
      fields.forEach(function (el) {
        var name = el.getAttribute("data-field-name");
        if (!name) {
          return;
        }
        var parsed = parseFieldValue(el);
        if (parsed.present) {
          obj[name] = parsed.value;
        }
      });
      jsonInput.value = JSON.stringify(obj, null, 2);
      if (sourceInput) {
        sourceInput.value = "form";
      }
    }

    function syncModeUi() {
      if (!realBox) {
        return;
      }
      var realSelected = modeRadios.some(function (radio) {
        return radio.checked && radio.value === "real";
      });
      realBox.hidden = !realSelected;
    }

    fields.forEach(function (el) {
      el.addEventListener("input", syncToJson);
      el.addEventListener("change", syncToJson);
    });

    if (jsonInput) {
      jsonInput.addEventListener("input", function () {
        if (sourceInput) {
          sourceInput.value = "json";
        }
      });
    }

    modeRadios.forEach(function (radio) {
      radio.addEventListener("change", syncModeUi);
    });
    syncModeUi();
  });
})();
