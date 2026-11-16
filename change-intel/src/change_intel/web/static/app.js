// Small progressive enhancements. Every page works without this file.
document.addEventListener("DOMContentLoaded", () => {
  // whole table rows link to the change
  document.querySelectorAll("tr[data-href]").forEach((tr) => {
    tr.style.cursor = "pointer";
    tr.addEventListener("click", (e) => { if (!e.target.closest("a,button")) location.href = tr.dataset.href; });
  });
  // filters that apply on change
  document.querySelectorAll("[data-autosubmit]").forEach((el) => el.addEventListener("change", () => el.form.submit()));
  // assess page: tabs and the busy state
  const tabs = document.querySelectorAll("input[name=mode]");
  const show = () => tabs.forEach((t) => {
    const pane = document.getElementById(t.dataset.pane);
    if (pane) pane.classList.toggle("on", t.checked);
  });
  tabs.forEach((t) => t.addEventListener("change", show));
  show();
  const form = document.getElementById("assess-form");
  if (form) form.addEventListener("submit", () => {
    form.classList.add("loading");
    const label = document.querySelector("#run-btn span");
    if (label) label.textContent = "Assessing…";
  });
});
