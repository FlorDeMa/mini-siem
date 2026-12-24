"use strict";

// Los textos vienen de registros que un atacante puede manipular. Por eso siempre se
// insertan como texto y nunca como HTML.

const SEVERITY = { critical: "crítica", high: "alta", medium: "media", low: "baja" };
const list = document.getElementById("list");
const detail = document.getElementById("detail");
const narrow = matchMedia("(max-width: 52rem)");

function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(...children);
  return node;
}

// La hora ya es la del servidor: se lee y se escribe en UTC para que no cambie.
function format(value, options) {
  return new Intl.DateTimeFormat("es", { ...options, timeZone: "UTC" }).format(new Date(`${value}Z`));
}

function formatDay(day) {
  return format(`${day}T00:00:00`, { dateStyle: "long" });
}

function showCase(item) {
  const log = el("pre");
  item.log.forEach(({ line, entered }, index) => {
    if (index) log.append("\n");
    log.append(entered ? el("strong", {}, line) : line);
  });

  const note = el("p", { class: "note" }, `Gravedad ${SEVERITY[item.severity]}. En MITRE ATT&CK: `);
  item.techniques.forEach(({ id, name }, index) => {
    if (index) note.append(", ");
    const href = `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
    note.append(el("a", { href, rel: "noopener noreferrer" }, name));
  });
  note.append(".");

  detail.replaceChildren(
    el("h1", { tabindex: "-1" }, item.title),
    el("p", {}, item.what),
    el("p", {}, item.advice),
    el("h2", {}, "En el registro"),
    log,
    ...(item.truncated ? [el("p", {}, "El registro original tiene más líneas de este caso.")] : []),
    note,
  );
}

function showMessage(title, text) {
  detail.replaceChildren(el("h1", {}, title), el("p", {}, text));
}

function render(report) {
  const oneDay = report.firstDay === report.lastDay;
  const dates = oneDay ? formatDay(report.firstDay) : `${formatDay(report.firstDay)} a ${formatDay(report.lastDay)}`;
  document.getElementById("date").textContent = report.simulated ? `${dates}, datos simulados` : dates;

  if (!report.cases.length) {
    showMessage("Sin ataques detectados", "Ningún evento activó una regla.");
    return;
  }

  const time = oneDay
    ? { hour: "numeric", minute: "2-digit" }
    : { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" };
  const buttons = report.cases.map((item) => {
    const button = el("button", { type: "button" },
      el("time", { datetime: item.time }, format(item.time, time)),
      el("span", { class: item.severity }, item.title));
    button.addEventListener("click", () => {
      select(button, item);
      // En el móvil el detalle queda debajo de la lista: se lleva hasta él.
      if (narrow.matches) {
        const heading = detail.querySelector("h1");
        heading.focus({ preventScroll: true });
        heading.scrollIntoView();
      }
    });
    return button;
  });
  function select(button, item) {
    buttons.forEach((other) => other.setAttribute("aria-current", String(other === button)));
    showCase(item);
  }
  list.append(...buttons);
  list.hidden = false;
  select(buttons[0], report.cases[0]);
}

fetch("datos.json")
  .then((response) => {
    if (!response.ok) throw new Error(String(response.status));
    return response.json();
  })
  .then(render)
  .catch((error) => {
    console.error(error);
    showMessage("No se pudieron cargar los datos",
      "Vuelve a crear el panel con «python -m mini_siem panel --servir» y recarga la página.");
  });
