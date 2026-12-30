// Optional enhancement for native markup. Also usable as a side-effect ES module.
// It watches the document, so content rendered later by a framework works too.
(() => {
  if (typeof document === "undefined") return;
  const ready = new WeakSet();
  const listen = (el, events) => {
    if (ready.has(el)) return;
    ready.add(el);
    for (const [type, run] of Object.entries(events))
      el.addEventListener(type, run);
  };

  function pairs(group) {
    const list = group.querySelector("nav");
    const tabs = list ? [...list.querySelectorAll("a")] : [];
    const panels = tabs.map((tab) =>
      document.getElementById(tab.hash.slice(1)),
    );
    const complete = panels.every((panel) => panel && group.contains(panel));
    return tabs.length && complete ? { list, tabs, panels } : null;
  }
  function select(group, index) {
    const { tabs, panels } = pairs(group);
    tabs.forEach((tab, i) => {
      tab.tabIndex = index === i ? 0 : -1;
      tab.setAttribute("aria-selected", String(index === i));
      panels[i].hidden = index !== i;
    });
    return tabs[index];
  }
  function tabs(group) {
    const found = pairs(group);
    if (!found) return;
    found.list.setAttribute("role", "tablist");
    found.tabs.forEach((tab, i) => {
      const panel = found.panels[i];
      tab.setAttribute("role", "tab");
      tab.id ||= panel.id + "-tab";
      tab.setAttribute("aria-controls", panel.id);
      panel.setAttribute("role", "tabpanel");
      panel.setAttribute("aria-labelledby", tab.id);
      panel.tabIndex = 0;
    });
    const current = found.tabs.findIndex(
      (tab) => tab.getAttribute("aria-selected") === "true",
    );
    select(group, Math.max(0, current));
    const position = (e) =>
      pairs(group)?.tabs.indexOf(e.target.closest("a")) ?? -1;
    listen(group, {
      click(e) {
        const i = position(e);
        if (i < 0) return;
        e.preventDefault();
        select(group, i);
      },
      keydown(e) {
        const i = position(e);
        if (i < 0) return;
        const { length } = pairs(group).tabs;
        const direction = getComputedStyle(group).direction === "rtl" ? -1 : 1;
        const next = {
          ArrowRight: i + direction,
          ArrowLeft: i - direction,
          Home: 0,
          End: length - 1,
          " ": i,
        }[e.key];
        if (next === undefined) return;
        e.preventDefault();
        select(group, (next + length) % length).focus();
      },
    });
  }

  const tipOf = (group) => group.querySelector("[role=tooltip]");
  function tip(group) {
    if (!tipOf(group)) return;
    if (!group.matches(":hover, :focus-within")) tipOf(group).hidden = true;
    const show = () => (tipOf(group).hidden = false);
    const hide = () => (tipOf(group).hidden = true);
    listen(group, {
      focusin: show,
      pointerenter: show,
      focusout: hide,
      pointerleave: () => group.matches(":focus-within") || hide(),
    });
  }
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    for (const group of document.querySelectorAll(".kron [data-k-tip]"))
      if (tipOf(group)) tipOf(group).hidden = true;
  });

  function commands(area) {
    listen(area, {
      input() {
        const text = area.querySelector("input").value.toLocaleLowerCase();
        const actions = [...area.querySelectorAll("a")];
        for (const item of actions)
          item.hidden = !item.textContent.toLocaleLowerCase().includes(text);
        area.querySelector("output").textContent = String(
          actions.filter((a) => !a.hidden).length,
        );
      },
    });
  }

  const kinds = Object.entries({
    ".kron [data-k-tabs]": tabs,
    ".kron [data-k-tip]": tip,
    ".kron [data-k-commands]": commands,
  });
  const around = (node) => {
    for (const [selector, setup] of kinds) {
      const group = node.closest?.(selector);
      if (group) setup(group);
    }
  };
  const within = (node) => {
    for (const [selector, setup] of kinds)
      for (const group of node.querySelectorAll(selector)) setup(group);
  };
  within(document);
  new MutationObserver((records) => {
    for (const { target, addedNodes } of records) {
      around(target);
      for (const node of addedNodes)
        if (node.nodeType === Node.ELEMENT_NODE && node.isConnected) {
          around(node);
          within(node);
        }
    }
  }).observe(document, { childList: true, subtree: true });
})();
