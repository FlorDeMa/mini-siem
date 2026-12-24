"use strict";

// Los textos vienen de registros que un atacante puede manipular. Por eso siempre se
// insertan como texto y nunca como HTML.

const SEVERITY = { critical: "crítica", high: "alta", medium: "media", low: "baja" };
const list = document.getElementById("list");
const detail = document.getElementById("detail");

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

function drawing(rule) {
  const ns = "http://www.w3.org/2000/svg";
  const root = document.createElementNS(ns, "svg");
  root.setAttribute("viewBox", "0 0 400 400");
  root.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(ns, "use");
  use.setAttribute("href", `#${rule}`);
  root.append(use);
  return root;
}

function logView(item) {
  const log = el("pre");
  item.log.forEach(({ line, entered }, index) => {
    if (index) log.append("\n");
    log.append(entered ? el("mark", {}, line) : line);
  });

  const techniques = el("p", {}, "En MITRE ATT&CK: ");
  item.techniques.forEach(({ id, name }, index) => {
    if (index) techniques.append(", ");
    const href = `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
    techniques.append(el("a", { href, rel: "noopener noreferrer" }, name));
  });

  const view = el("section", { class: "log", id: "log", "aria-label": "Registro" }, log);
  if (item.truncated) view.append(el("p", {}, "El registro original tiene más líneas de este caso."));
  view.append(techniques);
  view.hidden = true;
  return view;
}

function showCase(item, when) {
  const log = logView(item);
  const toggle = el("button", { type: "button", class: "toggle", "aria-controls": "log", "aria-expanded": "false" }, "Ver el registro");
  toggle.addEventListener("click", () => {
    log.hidden = !log.hidden;
    toggle.setAttribute("aria-expanded", String(!log.hidden));
    toggle.textContent = log.hidden ? "Ver el registro" : "Ocultar el registro";
  });

  detail.replaceChildren(el("article", { class: "case" },
    drawing(item.rule),
    el("div", { class: "text" },
      el("span", {}, `Gravedad ${SEVERITY[item.severity]}, ${when} desde ${item.ip}`),
      el("h1", { tabindex: "-1" }, item.title),
      el("p", {}, item.what),
      el("p", {}, item.advice),
      toggle),
    log));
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

  const buttons = report.cases.map((item) => {
    const button = el("button", { type: "button" }, drawing(item.rule), el("span", {}, item.title));
    button.addEventListener("click", () => {
      select(button, item);
      // El detalle está encima de la lista y puede haber quedado fuera de la pantalla.
      detail.querySelector("h1").focus({ preventScroll: true });
      if (detail.getBoundingClientRect().top < 0) detail.scrollIntoView();
    });
    return button;
  });
  function select(button, item) {
    buttons.forEach((other) => other.setAttribute("aria-current", String(other === button)));
    const hour = format(item.time, { hour: "numeric", minute: "2-digit" });
    const day = oneDay ? "" : `el ${format(item.time, { day: "numeric", month: "long" })} `;
    showCase(item, `${day}a las ${hour}`);
  }
  list.append(...buttons);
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
