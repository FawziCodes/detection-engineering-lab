// Filters on the index page, tabs and copy buttons on the rule pages. Everything is readable without it.
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const form = $("#filters");
if (form) {
  const rows = $$("#rows tr");
  const cells = $$("#matrix .cell");
  const fields = form.elements;
  let technique = "";

  const apply = () => {
    const words = fields.q.value.toLowerCase().split(/\s+/).filter(Boolean);
    let shown = 0;
    for (const row of rows) {
      const ok =
        words.every((w) => row.dataset.text.includes(w)) &&
        (!fields.platform.value || row.dataset.platform === fields.platform.value) &&
        (!fields.level.value || row.dataset.level === fields.level.value) &&
        (!technique || row.dataset.techniques.split(" ").includes(technique));
      row.hidden = !ok;
      shown += ok;
    }
    // The same technique can sit under several tactics, so all of its cells light up together.
    for (const cell of cells) cell.setAttribute("aria-pressed", String(cell.dataset.technique === technique));
    $("#matrix").classList.toggle("picking", Boolean(technique));
    const filtered = shown !== rows.length || technique;
    $("#shown").textContent = filtered ? `${shown} of ${rows.length} rules${technique ? `, ${technique}` : ""}` : `${shown} rules`;
    $("#none").hidden = shown > 0;
    $("#clear").hidden = !filtered;
  };

  form.addEventListener("input", apply);
  form.addEventListener("submit", (e) => e.preventDefault());
  form.addEventListener("reset", () => {
    technique = "";
    setTimeout(apply); // the fields are still full while the reset event runs
  });
  for (const cell of cells) {
    cell.addEventListener("click", () => {
      technique = technique === cell.dataset.technique ? "" : cell.dataset.technique;
      apply();
      if (technique) $("#rules-title").scrollIntoView({ block: "start" });
    });
  }
  apply(); // browsers restore field values on back
}

const tabs = $$("[role=tab]");
const select = (tab) => {
  for (const t of tabs) {
    const on = t === tab;
    t.setAttribute("aria-selected", String(on));
    t.tabIndex = on ? 0 : -1;
    $(`#${t.getAttribute("aria-controls")}`).hidden = !on;
  }
};
tabs.forEach((tab, i) => {
  tab.addEventListener("click", () => select(tab));
  tab.addEventListener("keydown", (e) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (!step) return;
    const next = tabs[(i + step + tabs.length) % tabs.length];
    select(next);
    next.focus();
  });
});
const wanted = tabs.find((t) => `#${t.dataset.format}` === location.hash);
if (wanted) select(wanted);

for (const button of $$(".copy")) {
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("pre", button.closest(".panel")).textContent);
      button.textContent = "Copied";
    } catch {
      button.textContent = "Copy failed";
    }
    setTimeout(() => (button.textContent = "Copy"), 1500);
  });
}
