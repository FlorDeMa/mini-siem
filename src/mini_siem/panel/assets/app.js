"use strict";

// Los textos vienen de registros que un atacante puede manipular. Por eso siempre se
// insertan como texto y nunca como HTML.

const SEVERITY = { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja" };
const SEVERITY_ORDER = Object.keys(SEVERITY);
const STATUS = { new: "Por revisar", open: "En revisión", closed: "Cerrado" };
const HEADINGS = { "": "Todos los avisos", new: "Por revisar", open: "En revisión", closed: "Cerrados" };

// Botones de cada estado: el primero es el paso siguiente.
const ACTIONS = {
  new: [["Empezar a revisar", "open"], ["Cerrar aviso", "closed"]],
  open: [["Cerrar aviso", "closed"], ["Dejar para después", "new"]],
  closed: [["Volver a abrir", "new"]],
};

const rows = document.getElementById("rows");
const detail = document.getElementById("detail");
const message = document.getElementById("message");
const search = document.getElementById("search");
const viewButtons = [...document.querySelectorAll("[data-view]")];
const sortButtons = [...document.querySelectorAll("[data-sort]")];
const narrow = matchMedia("(max-width: 64rem)");

let cases = [];
let oneDay = true;
let selected = null;
let view = "";
let sort = { by: "severity", ascending: false };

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
  const query = search.elements.text.value.trim().toLowerCase();
  return cases
    .filter((item) => (!view || item.status === view) && (!query || item.searchable.includes(query)))
    .sort((a, b) => {
      const direction = sort.ascending ? 1 : -1;
      const byTime = a.time.localeCompare(b.time);
      const bySeverity = SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity);
      return direction * (sort.by === "time" ? byTime : bySeverity) || byTime;
    });
}

function severityLabel(severity) {
  return el("span", { class: `severity ${severity}` }, SEVERITY[severity]);
}

function showDetail() {
  detail.focus({ preventScroll: true });
  detail.scrollIntoView();
}

function render() {
  const visible = visibleCases();
  rows.replaceChildren(...visible.map((item) => {
    const button = el("button", { type: "button", "aria-pressed": String(item === selected) }, item.title);
    const row = el("tr", { class: item === selected ? "selected" : "" },
      el("td", {}, severityLabel(item.severity)),
      el("td", { class: "name" }, button),
      el("td", { class: "origin" }, item.ip),
      el("td", { class: "time" }, formatTime(item.time)));
    row.addEventListener("click", () => {
      select(item);
      if (narrow.matches) showDetail();
      else rows.querySelector("[aria-pressed='true']")?.focus({ preventScroll: true });
    });
    return row;
  }));
  detail.hidden = !visible.length;
  message.textContent = visible.length ? ""
    : search.elements.text.value.trim() ? "Ningún aviso coincide con la búsqueda." : "No hay avisos aquí.";
  document.getElementById("heading").textContent = HEADINGS[view];
  for (const button of viewButtons) {
    const { view: status } = button.dataset;
    button.setAttribute("aria-pressed", String(status === view));
    button.querySelector("span").textContent = cases.filter((item) => !status || item.status === status).length;
  }
  for (const button of sortButtons) {
    const header = button.closest("th");
    if (button.dataset.sort === sort.by) header.setAttribute("aria-sort", sort.ascending ? "ascending" : "descending");
    else header.removeAttribute("aria-sort");
  }
}

// Si el aviso abierto ya no está en la lista, se abre el primero que sí está.
function refresh() {
  const visible = visibleCases();
  if (visible.length && !visible.includes(selected)) select(visible[0]);
  else render();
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

function actionsView(item) {
  const group = el("div", { class: "actions" });
  for (const [index, [label, status]] of ACTIONS[item.status].entries()) {
    const button = el("button", { type: "button", class: index ? "" : "next" }, label);
    button.addEventListener("click", () => {
      item.status = status;
      progress.save(item);
      const { scrollTop } = detail;
      select(item);
      detail.scrollTop = scrollTop;
      detail.querySelector(".actions button").focus({ preventScroll: true });
    });
    group.append(button);
  }
  return group;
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
  render();
  detail.scrollTop = 0;
  detail.replaceChildren(
    el("h2", {}, item.title),
    el("p", { class: "what" }, item.what),
    el("p", { class: "meta" }, severityLabel(item.severity), el("span", {}, item.ip),
      el("span", {}, formatTime(item.time)), el("span", {}, STATUS[item.status])),
    el("h3", {}, "Qué pasó"),
    el("ol", { class: "steps" }, ...item.steps.map(stepView)),
    el("h3", {}, "Qué hacer"),
    ...item.tasks.map((task, index) => taskView(item, task, index)),
    el("h3", {}, "Registro"),
    logView(item),
    ...(item.truncated ? [el("p", {}, "El registro original tiene más líneas de este caso.")] : []),
    actionsView(item),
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
    item.searchable = `${item.title} ${item.ip} ${SEVERITY[item.severity]} ${item.log.map(({ line }) => line).join(" ")}`.toLowerCase();
    progress.load(item);
  }

  search.addEventListener("input", refresh);
  search.addEventListener("submit", (event) => event.preventDefault());
  for (const button of viewButtons) {
    button.addEventListener("click", () => {
      view = button.dataset.view;
      refresh();
    });
  }
  for (const button of sortButtons) {
    button.addEventListener("click", () => {
      const by = button.dataset.sort;
      sort = { by, ascending: sort.by === by ? !sort.ascending : by === "time" };
      render();
    });
  }
  select(visibleCases()[0]);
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
