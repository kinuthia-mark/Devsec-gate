const form = document.querySelector("form");
if (form) {
  const [search, status, severity] = ["search", "status", "severity"].map(name => form.elements[name]);
  const none = document.getElementById("none");
  const filter = () => {
    const words = search.value.trim().toLowerCase();
    let shown = 0;
    for (const row of document.querySelectorAll("tbody tr")) {
      row.hidden = !(row.textContent.toLowerCase().includes(words)
        && (!status.value || row.dataset.status === status.value)
        && (!severity.value || row.dataset.severity === severity.value));
      shown += !row.hidden;
    }
    none.hidden = shown > 0;
  };
  form.addEventListener("input", filter);
  form.addEventListener("submit", event => event.preventDefault());
  // A jump from a mark must not land on a row the filter has hidden.
  addEventListener("hashchange", () => {
    const row = document.getElementById(location.hash.slice(1));
    if (row?.hidden) { form.reset(); filter(); row.scrollIntoView(); }
  });
  form.hidden = false;
}
