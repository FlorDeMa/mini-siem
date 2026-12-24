"use strict";

// Los textos vienen de registros que un atacante puede manipular. Por eso siempre se
// insertan como texto y nunca como HTML.

const SEVERITY = { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja" };
const SEVERITY_ORDER = Object.keys(SEVERITY);
const STATUS = { new: "Por revisar", open: "En revisión", closed: "Cerrado" };

const rows = document.getElementById("rows");
const detail = document.getElementById("detail");
const message = document.getElementById("message");
const filters = document.getElementById("filters");
const sortButtons = [...document.querySelectorAll("[data-sort]")];
const narrow = matchMedia("(max-width: 64rem)");

let cases = [];
let oneDay = true;
let selected = null;
let sort = { by: "severity", ascending: false };

function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(...children);
  return node;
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

// La hora ya es la del servidor: se lee y se escribe en UTC para que no cambie.
function format(value, options) {
  return new Intl.DateTimeFormat("es", { ...options, timeZone: "UTC" }).format(new Date(`${value}Z`));
}

function formatDay(day) {
  return format(`${day}T00:00:00`, { dateStyle: "long" });
}

function formatTime(value) {
  const day = oneDay ? {} : { day: "numeric", month: "short" };
  return format(value, { ...day, hour: "2-digit", minute: "2-digit" });
}

// El estado y las tareas se guardan solo en este navegador.
const progress = {
  key: "mini-siem",
  read() {
    try {
      return JSON.parse(localStorage.getItem(this.key)) ?? {};
    } catch {
      return {};
    }
  },
  load(item) {
    const saved = this.read()[item.id] ?? {};
    item.status = Object.hasOwn(STATUS, saved.status) ? saved.status : "new";
    item.done = Array.isArray(saved.done) ? saved.done : [];
  },
  save(item) {
    try {
      localStorage.setItem(this.key, JSON.stringify({ ...this.read(), [item.id]: { status: item.status, done: item.done } }));
    } catch {
      // Sin almacenamiento (modo privado, por ejemplo), el cambio dura hasta recargar.
    }
  },
};

function visibleCases() {
  const { text, status, severity } = Object.fromEntries(new FormData(filters));
  const query = text.trim().toLowerCase();
  const direction = sort.ascending ? 1 : -1;
  return cases
    .filter((item) => (!status || item.status === status)
      && (!severity || item.severity === severity)
      && (!query || item.searchable.includes(query)))
    .sort((a, b) => {
      const byTime = a.time.localeCompare(b.time);
      const bySeverity = SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity);
      return direction * (sort.by === "time" ? byTime : bySeverity) || byTime;
    });
}

function severityLabel(severity) {
  return el("span", { class: `severity ${severity}` }, SEVERITY[severity]);
}

function renderRows() {
  const visible = visibleCases();
  rows.replaceChildren(...visible.map((item) => {
    const button = el("button", { type: "button", class: "name", "aria-pressed": String(item === selected) },
      drawing(item.rule), el("span", {}, item.title));
    const row = el("tr", { class: `${item === selected ? "selected" : ""} ${item.status}` },
      el("td", {}, button),
      el("td", { class: "origin" }, item.ip),
      el("td", {}, formatTime(item.time)),
      el("td", {}, severityLabel(item.severity)),
      el("td", { class: "status" }, STATUS[item.status]));
    row.addEventListener("click", () => {
      select(item);
      rows.querySelector("[aria-pressed='true']")?.focus({ preventScroll: true });
      if (narrow.matches) {
        detail.focus({ preventScroll: true });
        detail.scrollIntoView();
      }
    });
    return row;
  }));
  message.textContent = visible.length ? "" : "Ningún aviso coincide con los filtros.";
  for (const button of sortButtons) {
    const header = button.closest("th");
    if (button.dataset.sort === sort.by) header.setAttribute("aria-sort", sort.ascending ? "ascending" : "descending");
    else header.removeAttribute("aria-sort");
  }
}

function stepView(step) {
  const text = el("div", {}, step.text);
  if (step.technique) {
    const { id, name } = step.technique;
    const href = `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
    text.append(el("a", { href, rel: "noopener noreferrer" }, `${id} ${name}`));
  }
  const time = format(step.time, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  return el("li", { class: step.severity ?? "" }, el("time", { datetime: step.time }, time), text);
}

function taskView(item, task, index) {
  const box = el("input", { type: "checkbox" });
  box.checked = item.done.includes(index);
  box.addEventListener("change", () => {
    item.done = box.checked ? [...item.done, index] : item.done.filter((other) => other !== index);
    progress.save(item);
  });
  return el("label", { class: "task" }, box, el("span", {}, task));
}

function statusView(item) {
  const choice = el("select", {}, ...Object.entries(STATUS).map(([value, label]) => el("option", { value }, label)));
  choice.value = item.status;
  choice.addEventListener("change", () => {
    item.status = choice.value;
    progress.save(item);
    renderRows();
  });
  return el("label", { class: "state" }, "Estado", choice);
}

function logView(item) {
  const log = el("pre", { tabindex: "0", role: "region", "aria-label": "Registro" });
  item.log.forEach(({ line, entered }, index) => {
    if (index) log.append("\n");
    log.append(entered ? el("mark", {}, line) : line);
  });
  return log;
}

function select(item) {
  selected = item;
  renderRows();
  detail.scrollTop = 0;
  detail.replaceChildren(
    el("div", { class: "title" }, drawing(item.rule),
      el("div", {}, el("h2", {}, item.title),
        el("div", { class: "meta" }, severityLabel(item.severity), el("span", {}, item.ip), el("span", {}, formatTime(item.time))))),
    el("p", { class: "what" }, item.what),
    statusView(item),
    el("h3", {}, "Qué pasó"),
    el("ol", { class: "steps" }, ...item.steps.map(stepView)),
    el("h3", {}, "Qué hacer"),
    ...item.tasks.map((task, index) => taskView(item, task, index)),
    el("h3", {}, "Registro"),
    logView(item),
    ...(item.truncated ? [el("p", {}, "El registro original tiene más líneas de este caso.")] : []),
  );
}

function start(report) {
  oneDay = report.firstDay === report.lastDay;
  const dates = oneDay ? formatDay(report.firstDay) : `${formatDay(report.firstDay)} a ${formatDay(report.lastDay)}`;
  document.getElementById("date").textContent = report.simulated ? `${dates}, datos simulados` : dates;

  cases = report.cases;
  if (!cases.length) {
    message.textContent = "Sin ataques detectados. Ningún evento activó una regla.";
    return;
  }
  for (const item of cases) {
    item.id = `${item.time} ${item.ip} ${item.rule}`;
    item.searchable = `${item.title} ${item.ip} ${item.log.map(({ line }) => line).join(" ")}`.toLowerCase();
    progress.load(item);
  }

  filters.addEventListener("input", renderRows);
  filters.addEventListener("submit", (event) => event.preventDefault());
  for (const button of sortButtons) {
    button.addEventListener("click", () => {
      const by = button.dataset.sort;
      sort = { by, ascending: sort.by === by ? !sort.ascending : by === "time" };
      renderRows();
    });
  }
  select(visibleCases()[0] ?? cases[0]);
}

fetch("datos.json")
  .then((response) => {
    if (!response.ok) throw new Error(String(response.status));
    return response.json();
  })
  .then(start)
  .catch((error) => {
    console.error(error);
    message.textContent = "No se pudieron cargar los datos. Vuelve a crear el panel con "
      + "«python -m mini_siem panel --servir» y recarga la página.";
  });
