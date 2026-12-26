// UX plan item 8: find a CVE or product among every tracked CVE, including the folded older ones. No network calls.
(() => {
  const box = document.querySelector("[data-cve-find]"), q = document.querySelector("[data-cve-q]");
  const count = document.querySelector("[data-cve-count]"), older = document.querySelector("details.cve-older");
  if (!box || !q) return;
  box.hidden = false;
  const rows = [...document.querySelectorAll("table.cards tbody tr")];
  q.addEventListener("input", () => {
    const term = q.value.trim().toLowerCase();
    let shown = 0;
    rows.forEach((tr) => { const hit = !term || tr.dataset.text.includes(term); tr.hidden = !hit; if (hit) shown += 1; });
    if (older && term) older.open = rows.some((tr) => !tr.hidden && older.contains(tr));
    count.textContent = term ? `${shown} match${shown === 1 ? "" : "es"}` : "";
  });
})();
