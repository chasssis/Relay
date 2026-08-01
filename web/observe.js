// relay observability dashboard — read-only, no build step.
// Fetches one JSON snapshot, then follows Server-Sent Events. It never sends
// anything but GETs: there is no control surface here by design.
"use strict";

const MAX_ROWS = 200;
const $ = (id) => document.getElementById(id);

let events = [];
let lastEventId = 0;
let source = null;

const filters = { category: "", severity: "", transport: "" };
for (const key of Object.keys(filters)) {
  $(`filter-${key}`).addEventListener("change", (event) => {
    filters[key] = event.target.value;
    renderEvents();
  });
}

function setStatus(text, kind) {
  const link = $("link");
  link.textContent = text;
  link.dataset.state = kind;
}

function cell(row, text) {
  const td = document.createElement("td");
  // textContent, never innerHTML: event text is server-supplied.
  td.textContent = text === null || text === undefined ? "—" : String(text);
  row.append(td);
  return td;
}

function seconds(value) {
  return value === null || value === undefined ? "—" : `${value.toFixed(1)}s`;
}

function renderTotals(snapshot) {
  const totals = snapshot.totals;
  const tiles = [
    ["active", totals.active],
    ["authenticated", totals.authenticated],
    ["unauthenticated", totals.unauthenticated],
    ["tcp", totals.tcp],
    ["ws", totals.ws],
    ["uptime", `${Math.round(snapshot.uptime_seconds)}s`],
    ["events", snapshot.event_seq],
  ];
  $("totals").replaceChildren(...tiles.map(([label, value]) => {
    const li = document.createElement("li");
    const strong = document.createElement("strong");
    strong.textContent = String(value);
    const span = document.createElement("span");
    span.textContent = label;
    li.append(strong, span);
    return li;
  }));
}

function renderSessions(sessions) {
  const body = $("sessions").tBodies[0];
  body.replaceChildren(...sessions.map((session) => {
    const row = document.createElement("tr");
    cell(row, session.connection_id);
    cell(row, session.transport);
    cell(row, session.identity);
    const state = cell(row, session.state);
    state.dataset.state = session.state;
    cell(row, seconds(session.age_seconds));
    cell(row, seconds(session.idle_seconds));
    cell(row, session.rtt_ms === null ? "—" : `${session.rtt_ms.toFixed(1)}ms`);
    cell(row, session.last_sequence);
    return row;
  }));
}

function renderCounters(counters) {
  const rows = Object.entries(counters).sort(([a], [b]) => a.localeCompare(b));
  $("counters").tBodies[0].replaceChildren(...rows.map(([name, total]) => {
    const row = document.createElement("tr");
    cell(row, name);
    cell(row, total);
    return row;
  }));
}

function renderEvents() {
  const visible = events.filter((event) =>
    (!filters.category || event.category === filters.category)
    && (!filters.severity || event.severity === filters.severity)
    && (!filters.transport || event.transport === filters.transport));
  const body = $("events").tBodies[0];
  body.replaceChildren(...visible.slice(-MAX_ROWS).reverse().map((event) => {
    const row = document.createElement("tr");
    cell(row, event.event_seq);
    cell(row, event.time);
    // Severity carries a text label as well as colour.
    const severity = cell(row, event.severity);
    severity.dataset.severity = event.severity;
    cell(row, event.category);
    cell(row, event.name);
    cell(row, event.transport);
    cell(row, event.connection_id);
    cell(row, event.identity);
    cell(row, event.code);
    cell(row, event.detail);
    return row;
  }));
}

function record(event) {
  events.push(event);
  if (events.length > MAX_ROWS) events = events.slice(-MAX_ROWS);
  lastEventId = Math.max(lastEventId, event.event_seq);
}

async function loadSnapshot() {
  const response = await fetch("/api/snapshot", { cache: "no-store" });
  const snapshot = await response.json();
  renderTotals(snapshot);
  renderSessions(snapshot.sessions);
  renderCounters(snapshot.counters);
  events = snapshot.events.slice(-MAX_ROWS);
  lastEventId = snapshot.event_seq;
  renderEvents();
}

function follow() {
  source = new EventSource(`/api/events?lastEventId=${lastEventId}`);
  source.addEventListener("open", () => setStatus("live", "live"));
  source.addEventListener("message", (message) => {
    try { record(JSON.parse(message.data)); }
    catch { return; }
    renderEvents();
  });
  source.addEventListener("error", () => {
    // EventSource reconnects on its own; Last-Event-ID resumes the stream.
    setStatus("reconnecting ...", "offline");
  });
}

// Session/counter tables come from the snapshot, so refresh them on a timer;
// the event stream itself is push-based.
async function refresh() {
  try {
    await loadSnapshot();
    if (source === null) follow();
  } catch (error) {
    setStatus(`snapshot failed: ${error.message || error}`, "offline");
  }
}

refresh();
setInterval(refresh, 1000);
