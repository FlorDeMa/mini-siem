"use strict";

// Los textos vienen de registros que un atacante puede manipular. Por eso siempre se
// insertan como texto (textContent) y nunca como HTML.

const SEVERITY = { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja" };
const TYPE = {
  login_failed: "Acceso fallido",
  login_success: "Acceso correcto",
  web_request: "Petición web",
  connection_blocked: "Conexión bloqueada",
};
const TARGET = {
  login_failed: "Cuenta",
  login_success: "Cuenta",
  web_request: "Página",
  connection_blocked: "Puerto",
};
const DAY = 86400;

const byId = (id) => document.getElementById(id);

function el(tag, options = {}, ...children) {
  const node = document.createElement(tag);
  if (options.className) node.className = options.className;
  node.append(...children);
  return node;
}

function svg(tag, attributes, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  if (text !== undefined) node.textContent = text;
  return node;
}

function clock(seconds, withSeconds = false) {
  const inDay = seconds % DAY;
  const parts = [Math.floor(inDay / 3600), Math.floor((inDay % 3600) / 60)];
  if (withSeconds) parts.push(inDay % 60);
  return parts.map((part, i) => (i ? String(part).padStart(2, "0") : part)).join(":");
}

function plural(count, one, many) {
  return `${count.toLocaleString("es")} ${count === 1 ? one : many}`;
}

function shorten(text, length) {
  return text.length > length ? `${text.slice(0, length - 1)}…` : text;
}

function readable(path) {
  try {
    return decodeURIComponent(path);
  } catch {
    return path;
  }
}

// Dibuja ahora y cada vez que cambia el ancho, para que el texto no se deforme.
function drawOnResize(container, label, draw) {
  let lastWidth = 0;
  new ResizeObserver(() => {
    const { clientWidth: width, clientHeight: height } = container;
    if (!width || width === lastWidth) return;
    lastWidth = width;
    const root = svg("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": label });
    draw(root, width, height);
    container.replaceChildren(root);
  }).observe(container);
}

function drawShifts(root, [start, end], days, x, top, base) {
  const ranges = start < end ? [[start, end]] : [[0, end], [start, 24]];
  for (let day = 0; day < days; day += 1) {
    for (const [from, to] of ranges) {
      const left = x(day * DAY + from * 3600);
      root.append(svg("rect", {
        class: "shift", x: left, y: top, height: base - top,
        width: x(day * DAY + to * 3600) - left,
      }));
    }
  }
}

function drawTimeAxis(root, days, x, width, base) {
  root.append(svg("line", { class: "axis", x1: x(0), x2: x(days * DAY), y1: base, y2: base }));
  if (days > 1) {
    // Con varios días, las horas no caben: se numera cada día.
    const every = Math.ceil(days / Math.max(1, Math.floor(width / 60)));
    for (let day = 0; day < days; day += every) {
      root.append(svg("text", { x: x(day * DAY), y: base + 20 }, `Día ${day + 1}`));
    }
    return;
  }
  const divisions = width < 560 ? 4 : 8;
  for (let i = 0; i <= divisions; i += 1) {
    const at = (DAY / divisions) * i;
    const anchor = i === 0 ? "start" : i === divisions ? "end" : "middle";
    root.append(svg("text", { x: x(at), y: base + 20, "text-anchor": anchor }, i === divisions ? "24:00" : clock(at)));
  }
}

function drawDay(report, root, width, height) {
  const total = report.days * DAY;
  const x = (seconds) => 12 + (seconds / total) * (width - 24);
  const top = 34;
  const base = height - 30;

  drawShifts(root, report.schedule, report.days, x, top, base);

  const max = Math.max(...report.activity);
  const step = (width - 24) / report.activity.length;
  report.activity.forEach((count, index) => {
    if (!count) return;
    const size = Math.max(2, (count / max) * (base - top - 6));
    root.append(svg("rect", {
      class: "bar", x: 12 + index * step, y: base - size, width: Math.max(1, step - 1), height: size,
    }));
  });

  for (const item of report.cases) {
    const at = x(item.time);
    root.append(
      svg("line", { class: `alert ${item.severity}`, x1: at, x2: at, y1: 24, y2: base }),
      svg("circle", { class: `flag ${item.severity}`, cx: at, cy: 18, r: 7 }),
    );
  }

  drawTimeAxis(root, report.days, x, width, base);
}

// Acceso fuera de horario: se dibuja sobre el día para que se vea que cae fuera.
function drawLogins(item, schedule, root, width, height) {
  const x = (seconds) => 14 + (seconds / DAY) * (width - 28);
  const top = 34;
  const base = height - 38;
  drawShifts(root, schedule, 1, x, top, base);
  root.append(svg("text", { x: 14, y: 20 }, "Horario laboral en la zona clara"));
  for (const event of item.events) {
    const at = x(event.time % DAY);
    root.append(
      svg("line", { class: `alert ${item.severity}`, x1: at, x2: at, y1: top, y2: base }),
      svg("circle", { class: "entered", cx: at, cy: (top + base) / 2, r: 8 }),
      svg("text", { x: at + 14, y: (top + base) / 2 + 4 }, clock(event.time)),
    );
  }
  drawTimeAxis(root, 1, x, width, base);
}

function drawCase(item, root, width, height) {
  const events = item.events;
  const targets = [...new Set(events.map((event) => event.target))];
  // Varios destinos: una altura por destino. Uno solo: sube con cada intento.
  const byTarget = targets.length > 1;
  const web = events.some((event) => event.type === "web_request");
  const levels = byTarget ? targets.length : events.length;

  const labels = byTarget && !web ? targets : Array.from({ length: levels }, (_, i) => String(i + 1));
  const left = byTarget && !web ? 100 : 44;
  const right = width - 24;
  const top = 34;
  const bottom = height - 38;

  const first = events[0].time;
  const last = events[events.length - 1].time;
  const x = (time) => (last === first ? (left + right) / 2 : left + 12 + ((time - first) / (last - first)) * (right - left - 12));
  const y = (level) => (levels === 1 ? (top + bottom) / 2 : bottom - (level / (levels - 1)) * (bottom - top));

  const axisTitle = !byTarget || web ? "Intentos" : `${TARGET[events[0].type]}s`;
  root.append(svg("text", { x: 14, y: 20 }, axisTitle));
  const every = Math.ceil(levels / Math.max(1, Math.floor((bottom - top) / 17)));
  for (let level = 0; level < levels; level += every) {
    root.append(svg("text", { x: 14, y: y(level) + 4 }, shorten(labels[level], 12)));
  }

  for (const alert of item.alerts) {
    const at = x(alert.time);
    root.append(svg("line", { class: `alert ${alert.severity}`, x1: at, x2: at, y1: top - 10, y2: bottom + 10 }));
  }

  events.forEach((event, index) => {
    const entered = event.type === "login_success";
    const dot = svg("circle", {
      class: entered ? "entered" : "dot",
      cx: x(event.time),
      cy: y(byTarget ? targets.indexOf(event.target) : index),
      r: entered ? 8 : 5,
    });
    dot.append(svg("title", {}, `${clock(event.time, true)} ${TYPE[event.type]}: ${readable(event.target)}`));
    root.append(dot);
  });

  if (first === last) {
    root.append(svg("text", { x: x(first), y: height - 12, "text-anchor": "middle" }, clock(first, true)));
  } else {
    root.append(
      svg("text", { x: x(first), y: height - 12 }, clock(first, true)),
      svg("text", { x: right, y: height - 12, "text-anchor": "end" }, clock(last, true)),
    );
  }
}

function evidenceTable(item) {
  const head = el("tr");
  for (const title of ["Hora", "Evento", "Destino"]) {
    const cell = el("th", {}, title);
    cell.scope = "col";
    head.append(cell);
  }
  const body = el("tbody");
  for (const event of item.events) {
    const target = event.type === "connection_blocked" ? `Puerto ${event.target}` : readable(event.target);
    const status = event.status ? ` (respuesta ${event.status})` : "";
    body.append(el("tr", {}, el("td", {}, clock(event.time, true)), el("td", {}, TYPE[event.type]), el("td", {}, target + status)));
  }
  return el("table", {}, el("thead", {}, head), body);
}

function caseView(item, index, schedule) {
  const severity = el("span", { className: `severity ${item.severity}` }, `Gravedad ${SEVERITY[item.severity].toLowerCase()}`);
  const show = `Ver ${plural(item.events.length, "evento", "eventos")}`;
  const button = el("button", {}, show);
  button.type = "button";

  const evidence = el("div", { className: "evidence" });
  evidence.id = `evidence-${index}`;
  evidence.hidden = true;
  evidence.tabIndex = 0;
  evidence.setAttribute("role", "region");
  evidence.setAttribute("aria-label", `Eventos de ${item.ip}`);
  button.setAttribute("aria-controls", evidence.id);
  button.setAttribute("aria-expanded", "false");
  button.addEventListener("click", () => {
    evidence.hidden = !evidence.hidden;
    if (!evidence.childElementCount) {
      evidence.append(evidenceTable(item));
      if (item.eventCount > item.events.length) {
        evidence.append(el("p", {}, `Se muestran los primeros ${item.events.length} de ${item.eventCount}.`));
      }
    }
    button.setAttribute("aria-expanded", String(!evidence.hidden));
    button.textContent = evidence.hidden ? show : "Ocultar eventos";
  });

  const alerts = el("ul", { className: "alerts" });
  for (const alert of item.alerts) {
    const link = el("a", {}, `${alert.technique} ${alert.techniqueName}`);
    link.href = `https://attack.mitre.org/techniques/${alert.technique.replace(".", "/")}/`;
    link.rel = "noopener noreferrer";
    alerts.append(el("li", {}, el("span", {}, clock(alert.time, true)), el("span", {}, alert.description), link));
  }

  const plot = el("div", { className: "screen plot" });
  drawOnResize(plot, `${item.title}: ${plural(item.events.length, "evento", "eventos")} desde ${item.ip}`,
    (root, width, height) => (item.events.every((event) => event.type === "login_success")
      ? drawLogins(item, schedule, root, width, height)
      : drawCase(item, root, width, height)));

  const info = el("div", {}, el("h3", {}, item.title), el("p", {}, severity, `, desde ${item.ip}`),
    el("p", { className: "advice" }, item.advice), button);
  return el("article", { className: "case" }, info, plot, alerts, evidence);
}

function render(report) {
  const date = new Date(`${report.date}T00:00:00Z`);
  const format = new Intl.DateTimeFormat("es", { dateStyle: "long", timeZone: "UTC" });
  const lastDay = new Date(date.getTime() + (report.days - 1) * DAY * 1000);
  byId("date").textContent = report.days === 1 ? format.format(date) : `${format.format(date)} a ${format.format(lastDay)}`;

  const events = plural(report.eventCount, "evento", "eventos");
  const [worst] = report.cases;
  if (worst) {
    byId("headline").textContent = worst.summary;
    byId("lead").textContent = `Ocurrió a las ${clock(worst.time)} desde ${worst.ip}. Es el caso más grave de los ` +
      `${report.cases.length} encontrados al revisar ${events}.`;
    if (report.cases.length === 1) {
      byId("lead").textContent = `Ocurrió a las ${clock(worst.time)} desde ${worst.ip}. Es el único caso en ${events}.`;
    }
    byId("cases").append(...report.cases.map((item, index) => caseView(item, index, report.schedule)));
    byId("cases-section").hidden = false;
  } else {
    byId("headline").textContent = "Sin ataques detectados";
    byId("lead").textContent = `Se revisaron ${events} y ninguno activó una regla.`;
  }

  byId("day").hidden = false;
  drawOnResize(byId("day-chart"), `Actividad: ${events} y ${plural(report.alertCount, "alerta", "alertas")}`,
    (root, width, height) => drawDay(report, root, width, height));
  const [start, end] = report.schedule;
  byId("legend").append(
    el("li", {}, "Barras: eventos registrados"),
    el("li", {}, `Zona clara: horario laboral, de ${start}:00 a ${end}:00`),
    el("li", {}, "Marcas: casos detectados"),
  );
  byId("origin").textContent = report.simulated
    ? "Los datos son simulados. Las IP pertenecen a rangos reservados para documentación y no son de nadie."
    : "Este panel contiene datos de registros reales. No lo publiques.";
}

fetch("datos.json")
  .then((response) => {
    if (!response.ok) throw new Error(String(response.status));
    return response.json();
  })
  .then(render)
  .catch((error) => {
    console.error(error);
    byId("headline").textContent = "No se pudieron cargar los datos";
    byId("lead").textContent = "Vuelve a crear el panel con «python -m mini_siem panel --servir» y recarga la página.";
  });
