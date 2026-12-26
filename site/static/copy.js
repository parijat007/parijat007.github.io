// Copy buttons and jump links on briefs. The copy buttons appear only where the clipboard is available; the text
// stays selectable anyway. No network calls.
(() => {
  const copy = (btn, text) => {
    const out = btn.nextElementSibling;
    btn.hidden = false;
    btn.addEventListener("click", () => {
      navigator.clipboard.writeText(text()).then(
        () => { if (out) out.textContent = "Copied."; },
        () => { if (out) out.textContent = "Copy blocked by the browser; select the text instead."; });
    });
  };
  if (navigator.clipboard) {
    // "Copy as ticket"
    document.querySelectorAll("details.ticket").forEach((d) => {
      const btn = d.querySelector("[data-copy]"), pre = d.querySelector("pre");
      if (btn && pre) copy(btn, () => pre.textContent);
    });
    // UX plan item 7: one Hunt line
    document.querySelectorAll("[data-copy-line]").forEach((btn) => {
      const line = btn.closest(".huntline").querySelector(".hunt-text");
      if (line) copy(btn, () => line.textContent.trim());
    });
  }
  // A jump link (or a shared #item-N link) opens the folded item or the Hunt list it points to.
  const open = () => {
    const el = location.hash && document.getElementById(location.hash.slice(1));
    if (!el) return;
    const d = el.matches("details") ? el : el.querySelector("details");
    if (d) d.open = true;
    for (let p = el.parentElement; p; p = p.parentElement) if (p.matches("details")) p.open = true;
  };
  window.addEventListener("hashchange", open);
  open();
})();
