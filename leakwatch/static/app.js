// Save a status as soon as it is picked; the Save button remains for keyboard users without JS.
document.querySelectorAll("article form").forEach((form) => {
  form.querySelector("button").hidden = true;
  form.querySelector("select").addEventListener("change", () => form.submit());
});
