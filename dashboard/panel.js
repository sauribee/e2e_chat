// Eve's panel: draws the events of Eve's two logs, streamed by dashboard.py.
// No cryptography here: the page only draws what Python wrote in the logs.
"use strict";

// The demo script (demo/guion.json), shown labelled as unknown to Eve.
let script = null;
let scriptFailed = false;

// Events received on the current connection, by log.
const counts = { server: 0, attack: 0 };

// ---------------------------------------------------------------- panel 1, the timeline

const HEADER_LEN = 40; // ratchet key (32 bytes), then pn and n (4 bytes each)

// One color per ratchet key, in order of first appearance. This is a validated
// categorical palette of eight: neighbors stay apart for color blind readers too. The
// demo script has exactly eight keys (four turns each); a ninth key takes the first
// color again, next to a different one, and every key is written beside its color.
const KEY_COLORS = [
  "#257de0", // blue
  "#f47230", // orange
  "#00b894", // aqua
  "#f2a600", // yellow
  "#ee7fac", // magenta
  "#008a17", // green
  "#6a4ce2", // violet
  "#ec4647", // red
];

const STATE_TEXT = {
  queued: "en cola",
  delivered: "entregado",
  dropped: "perdido",
  intercepted: "interceptado",
};

const timeline = {
  // msg_id -> {from, to, state, element}. Eve numbers from 1 again after a restart: the new
  // card does not remove the old one, and the events that follow go to the new one.
  cards: new Map(),
  keys: new Map(), // ratchet key (hex) -> index of its color
  conversation: 0, // messages stored so far between the script's victim and peer
  users: new Map(), // user -> true while connected
};

function plural(n, one, many) {
  return `${n} ${n === 1 ? one : many}`;
}

// Parse the 40-byte ratchet header: dh (32 bytes), pn and n (4 bytes each, big endian).
// Eve checks the base64 of the ciphertext but not the header, so a broken header gives
// {problem} instead of throwing.
function parseHeader(b64) {
  let bytes;
  try {
    if (typeof b64 !== "string") {
      throw new TypeError("not a string");
    }
    bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  } catch (error) {
    return { problem: "encabezado ilegible" };
  }
  if (bytes.length !== HEADER_LEN) {
    return { problem: `encabezado de ${plural(bytes.length, "byte", "bytes")}` };
  }
  const view = new DataView(bytes.buffer);
  const dh = Array.from(bytes.slice(0, 32), (b) => b.toString(16).padStart(2, "0")).join("");
  return { dh, pn: view.getUint32(32), n: view.getUint32(36) };
}

// The first time a ratchet key appears it takes the next color: each change of color
// is a Diffie-Hellman ratchet step seen from outside.
function keyColor(dh) {
  if (!timeline.keys.has(dh)) {
    timeline.keys.set(dh, timeline.keys.size % KEY_COLORS.length);
  }
  return KEY_COLORS[timeline.keys.get(dh)];
}

// The k-th message between the script's victim and peer gets the k-th label of the
// script, the same rule as the attacker (section 10 of Santiago's plan). From the first
// forged bundle on, the messages are those of the intermediary scene, not the script's.
function labelFor(event) {
  if (!script || !Array.isArray(script.messages) || mitm.forged.size > 0) {
    return null;
  }
  const pair = [script.victim, script.peer];
  if (event.from === event.to || !pair.includes(event.from) || !pair.includes(event.to)) {
    return null;
  }
  timeline.conversation += 1;
  const entry = script.messages[timeline.conversation - 1];
  return entry && typeof entry.label === "string" ? entry.label : null;
}

function displayName(user) {
  return typeof user === "string" && user ? user[0].toUpperCase() + user.slice(1) : "?";
}

// Local time of the computer that shows the panel, as HH:MM:SS.
function clockTime(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return String(iso);
  }
  return [date.getHours(), date.getMinutes(), date.getSeconds()]
    .map((part) => String(part).padStart(2, "0"))
    .join(":");
}

function span(className, text) {
  const element = document.createElement("span");
  element.className = className;
  element.textContent = text;
  return element;
}

function setState(entry, state) {
  entry.state = state;
  entry.element.dataset.state = state;
  entry.element.querySelector(".state").textContent = STATE_TEXT[state];
}

// The line above the cards: who is connected and how many messages wait for each one.
function showPresence() {
  const waiting = new Map();
  for (const entry of timeline.cards.values()) {
    if (entry.state === "queued") {
      waiting.set(entry.to, (waiting.get(entry.to) || 0) + 1);
    }
  }
  const parts = [];
  for (const [user, online] of timeline.users) {
    let text = `${displayName(user)}: ${online ? "en línea" : "fuera de línea"}`;
    if (waiting.get(user)) {
      text += `, ${waiting.get(user)} en cola`;
    }
    parts.push(text);
  }
  const presence = document.getElementById("presence");
  presence.textContent = parts.join(" · ");
  presence.hidden = parts.length === 0;
}

// The newest card is at the bottom; the list follows it unless someone scrolled up.
function isAtBottom(element) {
  return element.scrollHeight - element.scrollTop - element.clientHeight < 4;
}

function addCard(event, label) {
  const card = document.createElement("article");
  card.className = "card";
  card.dataset.msgId = event.msg_id;

  const top = document.createElement("div");
  top.className = "card-line";
  if (label) {
    const tag = span("label", label);
    tag.title = "guion, no lo conoce Eve";
    top.append(tag);
  }
  top.append(
    span("msg-id", `#${event.msg_id}`),
    span("route", `${displayName(event.from)} → ${displayName(event.to)}`),
    span("time", clockTime(event.time)),
    span("size", plural(event.size, "byte", "bytes")),
    span("state", ""),
  );

  const bottom = document.createElement("div");
  bottom.className = "card-line";
  const header = parseHeader(event.header);
  if (header.problem) {
    bottom.append(span("problem", header.problem));
  } else {
    card.dataset.key = header.dh;
    card.style.setProperty("--key", keyColor(header.dh));
    const key = span("key", header.dh.slice(0, 8));
    key.prepend(span("swatch", ""));
    bottom.append(key, span("counter", `pn ${header.pn}`), span("counter", `n ${header.n}`));
  }
  bottom.append(span("ciphertext", String(event.ciphertext)));

  card.append(top, bottom);
  return card;
}

function resetTimeline() {
  timeline.cards.clear();
  timeline.keys.clear();
  timeline.conversation = 0;
  timeline.users.clear();
  document.querySelectorAll("#timeline .card").forEach((card) => card.remove());
  document.getElementById("timeline-empty").hidden = false;
  showPresence();
}

// A card leaves the queue once: delivered with the ack, lost on purpose (--drop) or
// read by Eve in the intermediary scene.
function leaveQueue(event, state) {
  const entry = timeline.cards.get(event.msg_id);
  if (entry && entry.state === "queued") {
    setState(entry, state);
    showPresence();
  }
}

// What the script says a label said, or null without a script.
function scriptText(label) {
  if (!script || !Array.isArray(script.messages)) {
    return null;
  }
  const entry = script.messages.find((message) => message.label === label);
  return entry && typeof entry.text === "string" ? entry.text : null;
}

// The third line of a card, with each attempt of the attacker: what Eve read, or what
// the script says she could not read. A repeated attempt replaces the line.
function markAttempt(entry, event) {
  entry.reason = String(event.reason);
  entry.readable = event.readable === true;
  entry.element.dataset.readable = entry.readable;
  entry.element.querySelector(".attempt")?.remove();

  const line = document.createElement("div");
  line.className = "card-line attempt";
  line.append(span("verdict", entry.readable ? "Legible" : "Ilegible"));
  const text = entry.label ? scriptText(entry.label) : null;
  if (entry.readable && typeof event.plaintext === "string") {
    line.append(span("read", `«${event.plaintext}»`));
  } else if (!entry.readable && text !== null) {
    const tag = span("label", "guion");
    tag.title = "guion, no lo conoce Eve";
    line.append(tag, span("script-text", `«${text}»`));
  }
  entry.element.append(line);
}

// ---------------------------------------------------------------- panel 2, the theft

// The explanation of each reason (section 11 of Santiago's plan), readable ones first.
const REASONS = [
  ["skipped_key", "Legible", "clave saltada que Bob tenía guardada"],
  ["sending_chain", "Legible", "cadena de envío robada"],
  ["receiving_chain", "Legible", "cadena de recepción robada"],
  ["stolen_ratchet_key", "Legible", "Diffie-Hellman con la clave de trinquete robada"],
  ["deleted_key", "Ilegible", "su clave se borró antes del robo"],
  ["new_ratchet_key", "Ilegible", "par de trinquete generado después del robo"],
];

// One line per reason that occurred, with the labels of its messages in msg_id order.
// A reason outside the contract is shown as it came, after the known ones.
function showReasons() {
  const groups = new Map(REASONS.map(([reason, verdict, text]) => [reason, { verdict, text, names: [] }]));
  for (const [msgId, entry] of timeline.cards) {
    if (entry.reason === undefined) {
      continue;
    }
    if (!groups.has(entry.reason)) {
      const verdict = entry.readable ? "Legible" : "Ilegible";
      groups.set(entry.reason, { verdict, text: entry.reason, names: [] });
    }
    groups.get(entry.reason).names.push(entry.label || `#${msgId}`);
  }
  const list = document.getElementById("reasons");
  list.replaceChildren();
  for (const { verdict, text, names } of groups.values()) {
    if (names.length) {
      const item = document.createElement("li");
      const strong = document.createElement("strong");
      strong.textContent = `${verdict}:`;
      item.append(strong, ` ${text} (${names.join(", ")})`);
      list.append(item);
    }
  }
}

function resetTheft() {
  document.getElementById("theft-empty").hidden = false;
  document.getElementById("theft-loaded").hidden = true;
  document.getElementById("lost-thread").hidden = true;
  document.getElementById("reasons").replaceChildren();
}

// ---------------------------------------------------------------- panel 5, the comparison

// Rows of the comparison: the modes of the baseline events, then the Double Ratchet,
// which comes from the attempts.
const MODES = [
  ["static", "Fija"],
  ["symmetric", "Simétrico"],
  ["double", "Doble"],
];

const comparison = { cells: new Map() }; // label -> {static, symmetric, double} cells

// One column per label of the script and a thick line before the first label after
// steal_after, the moment of the theft. Built once, when the script arrives.
function buildComparison() {
  if (!script || !Array.isArray(script.messages)) {
    return;
  }
  const labels = script.messages.map((message) => message.label);
  const firstAfter = labels.indexOf(script.steal_after) + 1; // 0 without steal_after
  const table = document.getElementById("comparison-table");
  const head = table.createTHead().insertRow();
  head.append(document.createElement("th"));
  labels.forEach((label, index) => {
    const th = document.createElement("th");
    th.textContent = label;
    th.classList.toggle("theft", index === firstAfter && firstAfter > 0);
    head.append(th);
  });
  const body = table.createTBody();
  for (const [mode, name] of MODES) {
    const row = body.insertRow();
    const th = document.createElement("th");
    th.scope = "row";
    th.textContent = name;
    row.append(th);
    labels.forEach((label, index) => {
      const cell = row.insertCell();
      cell.classList.toggle("theft", index === firstAfter && firstAfter > 0);
      if (!comparison.cells.has(label)) {
        comparison.cells.set(label, {});
      }
      comparison.cells.get(label)[mode] = cell;
    });
  }
}

// Fill one cell; a label or a mode that the table does not have is ignored.
function setCell(label, mode, readable) {
  const cell = comparison.cells.get(label)?.[mode];
  if (!cell) {
    return;
  }
  cell.textContent = readable ? "sí" : "no";
  cell.dataset.readable = readable;
  document.getElementById("comparison-empty").hidden = true;
  document.getElementById("comparison-table").hidden = false;
  document.getElementById("comparison-legend").hidden = false;
}

function resetComparison() {
  for (const cells of comparison.cells.values()) {
    for (const cell of Object.values(cells)) {
      cell.textContent = "";
      delete cell.dataset.readable;
    }
  }
  const empty = document.getElementById("comparison-empty");
  empty.textContent = comparison.cells.size
    ? "Sin datos de la comparación."
    : "Sin guion no hay comparación.";
  empty.hidden = false;
  document.getElementById("comparison-table").hidden = true;
  document.getElementById("comparison-legend").hidden = true;
}

// ---------------------------------------------------------------- panel 6, the intermediary

const mitm = { forged: new Set() }; // "requested_by>user" of each forged bundle served

// The scene runs on logs of its own, without the attacker: panel 6 takes the right
// column and panels 2 and 5, which have nothing to show, give it their place.
function showMitm() {
  document.querySelector(".grid").classList.add("scene-mitm");
  document.getElementById("panel-mitm").hidden = false;
}

// One warning per requester and victim, however many forged bundles Eve hands out.
function warnForged(event) {
  const pair = `${event.requested_by}>${event.user}`;
  if (mitm.forged.has(pair)) {
    return;
  }
  mitm.forged.add(pair);
  const warning = document.createElement("p");
  warning.className = "forged";
  warning.textContent =
    `Eve en medio: le entregó a ${displayName(event.requested_by)} ` +
    `un paquete falso de ${displayName(event.user)}.`;
  document.getElementById("mitm-forged").append(warning);
  showMitm();
}

// Each message Eve read with her forged keys, large, under who wrote it to whom.
function addRead(event) {
  const entry = timeline.cards.get(event.msg_id);
  const about = [`#${event.msg_id}`];
  if (entry) {
    about.push(`${displayName(entry.from)} → ${displayName(entry.to)}`);
  }
  about.push(clockTime(event.time));
  const item = document.createElement("li");
  item.append(span("mitm-about", about.join(" · ")), span("mitm-text", `«${event.plaintext}»`));
  const body = document.getElementById("mitm");
  const follow = isAtBottom(body);
  document.getElementById("mitm-empty").hidden = true;
  document.getElementById("mitm-reads").append(item);
  if (follow) {
    body.scrollTop = body.scrollHeight;
  }
  showMitm();
}

function resetMitm() {
  mitm.forged.clear();
  document.querySelector(".grid").classList.remove("scene-mitm");
  document.getElementById("panel-mitm").hidden = true;
  document.getElementById("mitm-forged").replaceChildren();
  document.getElementById("mitm-reads").replaceChildren();
  document.getElementById("mitm-empty").hidden = false;
}

// ---------------------------------------------------------------- events

// One handler per event of section 5.9 of the master plan. Panel 1 came with step
// Santiago 12, panels 2 and 5 with step Santiago 15, panel 6 with step Santiago 16;
// phase 2 fills in the others. An event that is not here is ignored.
const handlers = {
  // server_log.jsonl
  registered(event) {},
  connected(event) {
    timeline.users.set(event.user, true);
    showPresence();
  },
  disconnected(event) {
    timeline.users.set(event.user, false);
    showPresence();
  },
  bundle_served(event) {
    if (event.forged === true) {
      warnForged(event);
    }
  },
  stored(event) {
    const list = document.getElementById("timeline");
    const follow = isAtBottom(list);
    document.getElementById("timeline-empty").hidden = true;
    const label = labelFor(event);
    const entry = {
      from: event.from,
      to: event.to,
      label,
      state: "queued",
      element: addCard(event, label),
    };
    setState(entry, "queued");
    timeline.cards.set(event.msg_id, entry);
    if (!timeline.users.has(event.to)) {
      timeline.users.set(event.to, false); // a recipient that never connected
    }
    list.append(entry.element);
    if (follow) {
      list.scrollTop = list.scrollHeight;
    }
    showPresence();
  },
  delivered(event) {
    leaveQueue(event, "delivered");
  },
  dropped(event) {
    leaveQueue(event, "dropped");
  },
  mitm_read(event) {
    leaveQueue(event, "intercepted"); // Eve never queues it: the victim gets nothing
    addRead(event);
  },
  // attack_log.jsonl
  state_loaded(event) {
    document.getElementById("theft-empty").hidden = true;
    const loaded = document.getElementById("theft-loaded");
    loaded.textContent =
      `Eve cargó el estado robado de ${displayName(event.victim)} ` +
      `a las ${clockTime(event.time)}.`;
    loaded.hidden = false;
  },
  attempt(event) {
    const entry = timeline.cards.get(event.msg_id);
    if (!entry) {
      return; // the attacker reads Eve's log, so this does not happen
    }
    const list = document.getElementById("timeline");
    const follow = isAtBottom(list); // the card grows by one line
    markAttempt(entry, event);
    if (follow) {
      list.scrollTop = list.scrollHeight;
    }
    document.getElementById("theft-empty").hidden = true;
    // The mirror gives new_ratchet_key only after the theft (otherwise deleted_key):
    // the first one is the moment the conversation heals.
    if (entry.reason === "new_ratchet_key") {
      document.getElementById("lost-thread").hidden = false;
    }
    showReasons();
    if (entry.label) {
      setCell(entry.label, "double", entry.readable);
    }
  },
  baseline(event) {
    if (event.mode === "static" || event.mode === "symmetric") {
      setCell(event.label, event.mode, event.readable === true);
    }
  },
};

// Each connection sends every event again from the start, so whatever was drawn
// before is forgotten: a reconnection redraws the same state instead of doubling it.
function reset() {
  counts.server = 0;
  counts.attack = 0;
  resetTimeline();
  resetTheft();
  resetComparison();
  resetMitm();
  showStatus(false);
}

// The status line at the foot of the page.
function showStatus(offline) {
  const status = document.getElementById("status");
  let text = offline
    ? "Sin conexión con el panel; reintentando."
    : `Conectado: ${plural(counts.server, "evento", "eventos")} de Eve y ` +
      `${counts.attack} del atacante.`;
  if (scriptFailed) {
    text += " No se pudo leer el guion.";
  }
  status.textContent = text;
  status.classList.toggle("offline", offline);
}

function dispatch(message) {
  const event = JSON.parse(message.data);
  counts[event.source === "attack" ? "attack" : "server"] += 1;
  const handler = handlers[event.event];
  if (handler) {
    handler(event);
  }
  showStatus(false);
}

async function loadScript() {
  try {
    const response = await fetch("/guion.json");
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    script = await response.json();
    buildComparison();
  } catch (error) {
    scriptFailed = true; // the status line says so once connected
  }
}

function connect() {
  const source = new EventSource("/events");
  source.onopen = reset;
  source.onmessage = dispatch;
  // EventSource retries on its own after an error.
  source.onerror = () => showStatus(true);
}

// The script is read before the events, so that the first cards already get their
// labels; without a script the panel connects all the same.
loadScript().then(connect);
