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

// The bytes of a base64 string, or null if it is not one.
function fromBase64(b64) {
  if (typeof b64 !== "string") {
    return null;
  }
  try {
    return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  } catch (error) {
    return null;
  }
}

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// Parse the 40-byte ratchet header: dh (32 bytes), pn and n (4 bytes each, big endian).
// Eve checks the base64 of the ciphertext but not the header, so a broken header gives
// {problem} instead of throwing.
function parseHeader(b64) {
  const bytes = fromBase64(b64);
  if (bytes === null) {
    return { problem: "encabezado ilegible" };
  }
  if (bytes.length !== HEADER_LEN) {
    return { problem: `encabezado de ${plural(bytes.length, "byte", "bytes")}` };
  }
  const view = new DataView(bytes.buffer);
  return { dh: toHex(bytes.slice(0, 32)), pn: view.getUint32(32), n: view.getUint32(36) };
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

// A header counter: its name as a math variable, then its value.
function headerCounter(name, value) {
  const element = span("counter", String(value));
  element.prepend(span("counter-name", name));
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
  const chips = [];
  for (const [user, online] of timeline.users) {
    // A dot and the words: online or not is never told by the color alone.
    const chip = span("presence-user", "");
    chip.dataset.online = online;
    const name = document.createElement("strong");
    name.textContent = displayName(user);
    let text = ` ${online ? "en línea" : "fuera de línea"}`;
    if (waiting.get(user)) {
      text += `, ${waiting.get(user)} en cola`;
    }
    chip.append(name, text);
    chips.push(chip);
  }
  const presence = document.getElementById("presence");
  presence.replaceChildren(...chips);
  presence.hidden = chips.length === 0;
}

// The newest card is at the bottom; the list follows it unless someone scrolled up.
function isAtBottom(element) {
  return element.scrollHeight - element.scrollTop - element.clientHeight < 4;
}

function addCard(event, label, header) {
  const card = document.createElement("article");
  card.className = "card";
  card.dataset.msgId = event.msg_id;
  card.dataset.from = String(event.from); // presentation only: the lane of the card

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
    span("state pill", ""),
  );

  const bottom = document.createElement("div");
  bottom.className = "card-line";
  if (header.problem) {
    bottom.append(span("problem", header.problem));
  } else {
    card.dataset.key = header.dh;
    card.style.setProperty("--key", keyColor(header.dh));
    const key = span("key", header.dh.slice(0, 8));
    key.prepend(span("swatch", ""));
    bottom.append(key, headerCounter("pn", header.pn), headerCounter("n", header.n));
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

// "Legible" or "Ilegible" as a filled word; the style also says it with a sign.
function verdict(readable) {
  const element = span("verdict pill", readable ? "Legible" : "Ilegible");
  element.dataset.readable = readable;
  return element;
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
  line.append(verdict(entry.readable));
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
  const groups = new Map(
    REASONS.map(([reason, word, text]) => [
      reason,
      { readable: word === "Legible", text, names: [] },
    ]),
  );
  for (const [msgId, entry] of timeline.cards) {
    if (entry.reason === undefined) {
      continue;
    }
    if (!groups.has(entry.reason)) {
      groups.set(entry.reason, { readable: entry.readable, text: entry.reason, names: [] });
    }
    // A script label keeps its dashed box; a message without one goes by its number.
    const name = entry.label ? span("label", entry.label) : span("chip", `#${msgId}`);
    groups.get(entry.reason).names.push(name);
  }
  const list = document.getElementById("reasons");
  list.replaceChildren();
  for (const { readable, text, names } of groups.values()) {
    if (names.length) {
      const item = document.createElement("li");
      item.className = "reason";
      const about = span("reason-text", text);
      about.append(...names);
      item.append(verdict(readable), about);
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

// ---------------------------------------------------------------- panel 3, the chains

// Before the stolen state Eve has no key at all: every box is drawn empty.
const chains = { loaded: false };

// The reasons with which Eve holds a chain key and not a single message key: from that
// key on she derives every key of the chain, the next one included.
const CHAIN_REASONS = ["sending_chain", "receiving_chain", "stolen_ratchet_key"];

// The root of a row stands for the root step that started its chain. It is full when
// Eve knows the chain from its first key: she did the Diffie-Hellman herself with the
// stolen ratchet key, or the chain she stole had not used any key yet (its message with
// n = 0 is readable through the chain). Otherwise the first keys were deleted before
// the theft and Eve cannot go back to them.
function rootKnown(entries) {
  return entries.some(
    (entry) =>
      entry.reason === "stolen_ratchet_key" ||
      (entry.n === 0 && (entry.reason === "sending_chain" || entry.reason === "receiving_chain")),
  );
}

function chainBox(text, classes, title) {
  const box = span(`box ${classes}`.trim(), text);
  if (title) {
    box.title = title;
  }
  return box;
}

function chainRow(who, root) {
  const row = document.createElement("div");
  row.className = "chain-row";
  row.append(who, root);
  return row;
}

// One row per ratchet key, in the order of panel 1's colors: who sent with it, the root,
// then one box per message in n order. A message with a broken header has no key and no
// box. The cut line goes before the first chain that Eve can no longer follow.
function drawChains() {
  const rows = new Map(Array.from(timeline.keys.keys(), (dh) => [dh, []]));
  for (const entry of timeline.cards.values()) {
    if (entry.dh !== undefined) {
      rows.get(entry.dh).push(entry);
    }
  }

  const sk = chainBox("SK", "root", "SK sale de X3DH: Eve nunca la conoce");
  const container = document.getElementById("chain-rows");
  container.replaceChildren(chainRow(span("chain-who", "X3DH"), sk));
  let cut = false;
  for (const [dh, entries] of rows) {
    if (!entries.length) {
      continue;
    }
    entries.sort((a, b) => a.n - b.n || a.msgId - b.msgId);
    if (!cut && chains.loaded && entries.some((entry) => entry.reason === "new_ratchet_key")) {
      cut = true;
      const line = document.createElement("p");
      line.className = "chain-cut";
      line.textContent = "Diffie-Hellman nuevo: Eve pierde la cadena";
      container.append(line);
    }

    const who = span("chain-who", displayName(entries[0].from));
    who.prepend(span("swatch", ""));
    who.title = `clave de trinquete ${dh.slice(0, 8)}`;
    const root = chainBox("RK", chains.loaded && rootKnown(entries) ? "root full" : "root");
    const row = chainRow(who, root);
    row.style.setProperty("--key", keyColor(dh));
    for (const entry of entries) {
      const full = chains.loaded && entry.readable === true;
      const name = entry.label || `#${entry.msgId}`;
      row.append(span("arrow", "→"), chainBox(name, full ? "full" : "", `n ${entry.n}`));
    }
    const last = entries[entries.length - 1];
    if (chains.loaded && CHAIN_REASONS.includes(last.reason)) {
      const next = chainBox("siguiente", "next", "la clave siguiente: Eve ya puede derivarla");
      row.append(span("arrow", "→"), next);
    }
    container.append(row);
  }
  document.getElementById("chains-before").hidden = chains.loaded;
}

function resetChains() {
  chains.loaded = false;
  drawChains();
}

// ---------------------------------------------------------------- panel 4, the bundle

const bundle = {
  owner: null, // the user of the first real bundle Eve served: the panel shows theirs
  published: new Map(), // user -> {identity, signed, count, time} of their last registered
  left: new Map(), // user -> one-time prekeys left, from registered and bundle_served
  requests: new Map(), // user -> [{by, time, prekeyId}] since their last registered
  initials: new Map(), // user -> the first stored to them with an initial since then
};

// A public key in base64 as its first 8 hex digits, without the 0x05 type byte of
// Encode(PK) (section 5.2 of the master plan).
function shortKey(b64) {
  let bytes = fromBase64(b64);
  if (bytes === null || bytes.length === 0) {
    return "?";
  }
  if (bytes.length === 33 && bytes[0] === 0x05) {
    bytes = bytes.slice(1);
  }
  return toHex(bytes.slice(0, 4));
}

const MATHML = "http://www.w3.org/1998/Math/MathML";

// A MathML element with its children: text or other elements. Built node by node, never
// as markup taken from the logs.
function mathml(tag, ...children) {
  const element = document.createElementNS(MATHML, tag);
  element.append(...children);
  return element;
}

// A name in math: digits are numbers, anything else an identifier (upright when it has
// more than one letter, such as IK or KDF, as in the papers).
function token(text) {
  return mathml(/^[0-9]+$/.test(text) ? "mn" : "mi", text);
}

// The MathML of a key name with its subscript, such as IK with B.
function symbol(base, sub) {
  return mathml("msub", token(base), token(sub));
}

// A key name with its subscript, as a formula of its own.
function sym(base, sub) {
  return mathml("math", symbol(base, sub));
}

// Text in the font of the formulas, for the parentheses and commas around them.
function fn(text) {
  return span("fn", text);
}

// A key name followed by its number, if it has one, and by what Eve sees of it.
function pub(base, sub, shown, id = null) {
  const element = span("key-name", "");
  element.append(sym(base, sub), id === null ? "" : ` #${id}`, span("pub", shown));
  return element;
}

// A key name followed by its number only: Eve's log gives no more of it.
function numbered(base, sub, id) {
  const element = span("key-name", "");
  element.append(sym(base, sub), ` #${id}`);
  return element;
}

// SK = KDF(DH1 || ... || DHk), with the k Diffie-Hellman of the initial: one formula.
function skLine(k) {
  const inside = [];
  for (let i = 1; i <= k; i += 1) {
    if (i > 1) {
      inside.push(mathml("mo", "‖"));
    }
    inside.push(symbol("DH", String(i)));
  }
  const fence = (text) => {
    const element = mathml("mo", text);
    element.setAttribute("stretchy", "false");
    return element;
  };
  const right = mathml("math", token("KDF"), fence("("), ...inside, fence(")"));
  return equation(mathml("math", token("SK")), right, "sk");
}

// One row of the equations: left side, equals sign, right side, aligned in columns.
function equation(left, right, className = "") {
  const item = document.createElement("li");
  item.className = className;
  const sides = [span("eq-left", ""), span("eq-sign", "="), span("eq-right", "")];
  sides[0].append(left);
  sides[2].append(...[].concat(right));
  item.append(...sides);
  return item;
}

// A row that is not an equation, across the three columns.
function wholeRow(...parts) {
  const item = listItem(...parts);
  item.className = "whole";
  return item;
}

function listItem(...parts) {
  const item = document.createElement("li");
  item.append(...parts);
  return item;
}

function block(title, ...children) {
  const element = document.createElement("div");
  element.className = "bundle-block";
  const heading = document.createElement("h3");
  heading.append(...[].concat(title));
  element.append(heading, ...children);
  return element;
}

function lines(...items) {
  const list = document.createElement("ul");
  list.className = "bundle-lines";
  list.append(...items);
  return list;
}

// Until a real bundle is served, the panel shows the script's victim, or else the first
// user that registered.
function bundleOwner() {
  if (bundle.owner !== null) {
    return bundle.owner;
  }
  if (script && bundle.published.has(script.victim)) {
    return script.victim;
  }
  const first = bundle.published.keys().next();
  return first.done ? null : first.value;
}

// The four Diffie-Hellman of X3DH, with the public keys that Eve sees: the requester's
// from the initial of the first message, the owner's from what they published. The
// one-time prekey goes by number, since registered only counts them.
function x3dhLines(owner, published, initial) {
  const a = displayName(initial.from)[0];
  const b = displayName(owner)[0];
  const data = initial.initial;
  if (data.fake === true) {
    const identity = data.identity && typeof data.identity === "object" ? data.identity.dh : null;
    return [wholeRow("Saludo falso, sin efímera: solo ", pub("IK", a, shortKey(identity)))];
  }
  const ik = pub("IK", b, published ? shortKey(published.identity.dh) : "?");
  // The signed prekey of the initial is the published one unless Bob rotated it.
  const spkKnown = published && published.signed.id === data.signed_prekey_id;
  const spk = () =>
    spkKnown ? pub("SPK", b, shortKey(published.signed.public)) : sym("SPK", b);
  const ek = () => pub("EK", a, shortKey(data.ephemeral_key));
  const dh = (k, left, right) =>
    equation(sym("DH", String(k)), [fn("DH("), left, fn(", "), right, fn(")")]);
  const items = [
    dh(1, pub("IK", a, shortKey(data.identity_dh)), spk()),
    dh(2, ek(), ik),
    dh(3, ek(), spk()),
  ];
  const opk = data.one_time_prekey_id;
  if (opk === null || opk === undefined) {
    items.push(wholeRow(sym("DH", "4"), ": el paquete no traía preclave de un solo uso"));
    items.push(skLine(3));
  } else {
    items.push(dh(4, ek(), numbered("OPK", b, opk)), skLine(4));
  }
  return items;
}

// Below this many one-time prekeys Eve tells the owner to upload more (prekeys_low).
const PREKEYS_LOW = 5;

// A bar with the prekeys left out of those published: it empties with each bundle, and
// turns red where the server warns the owner.
function prekeysBar(left, total) {
  const bar = document.createElement("div");
  bar.className = "prekeys-bar";
  bar.classList.toggle("low", left < PREKEYS_LOW);
  bar.title = `${left} de ${total}`;
  const fill = document.createElement("span");
  fill.style.width = `${Math.max(0, Math.min(1, left / total)) * 100}%`;
  bar.append(fill);
  return bar;
}

function drawBundle() {
  const owner = bundleOwner();
  document.getElementById("bundle-title").textContent =
    owner === null ? "El paquete" : `El paquete de ${displayName(owner)}`;
  const published = owner === null ? undefined : bundle.published.get(owner);
  const requests = owner === null ? [] : bundle.requests.get(owner) || [];
  const initial = owner === null ? undefined : bundle.initials.get(owner);
  const empty = !published && !requests.length && !initial;
  document.getElementById("bundle-empty").hidden = !empty;

  const publishedPart = document.getElementById("bundle-published");
  publishedPart.replaceChildren();
  if (published) {
    const b = displayName(owner)[0];
    const spk = pub("SPK", b, shortKey(published.signed.public), published.signed.id);
    const count = plural(published.count, "preclave", "preclaves");
    publishedPart.append(
      block(
        `Lo que publicó a las ${clockTime(published.time)}`,
        lines(
          listItem(pub("IK", b, shortKey(published.identity.dh)), ", su identidad"),
          listItem(spk, ", firmada con ", sym("IK", b)),
          listItem(sym("OPK", b), `: ${count} de un solo uso`),
        ),
      ),
    );
  }

  const requestsPart = document.getElementById("bundle-requests");
  requestsPart.replaceChildren();
  const left = owner === null ? undefined : bundle.left.get(owner);
  if (Number.isInteger(left)) {
    const counter = document.createElement("p");
    counter.className = "prekeys-left";
    counter.classList.toggle("low", left < PREKEYS_LOW);
    counter.append(
      left === 1 ? "Queda " : "Quedan ",
      span("count", String(left)),
      left === 1 ? " preclave de un solo uso" : " preclaves de un solo uso",
    );
    const items = requests.map((request) => {
      const who = `${displayName(request.by)} pidió el paquete a las ${clockTime(request.time)}`;
      return listItem(
        request.prekeyId === null
          ? `${who}, sin preclave: no quedaba ninguna.`
          : `${who} y se llevó la preclave #${request.prekeyId}.`,
      );
    });
    const requestsBlock = document.createElement("div");
    requestsBlock.className = "bundle-block";
    requestsBlock.append(counter);
    if (published && Number.isInteger(published.count) && published.count > 0) {
      requestsBlock.append(prekeysBar(left, published.count));
    }
    requestsBlock.append(lines(...items));
    requestsPart.append(requestsBlock);
  }

  const x3dhPart = document.getElementById("bundle-x3dh");
  x3dhPart.replaceChildren();
  if (initial) {
    const where = initial.label || `el mensaje #${initial.msgId}`;
    const sees = document.createElement("p");
    sees.className = "eve-sees";
    sees.textContent = "Eve ve todas las públicas y ninguna privada: no calcula ningún DH ni SK.";
    const title = `X3DH de ${displayName(initial.from)}, en ${where}`;
    const equations = lines(...x3dhLines(owner, published, initial));
    equations.classList.add("equations");
    x3dhPart.append(block(title, equations), sees);
  }
}

function resetBundle() {
  bundle.owner = null;
  bundle.published.clear();
  bundle.left.clear();
  bundle.requests.clear();
  bundle.initials.clear();
  drawBundle();
}

// ---------------------------------------------------------------- the right column

// The right column shows one view at a time: panel 4 before the theft, panels 2 and 5
// from the moment Eve loads the stolen state, panel 3 when asked. A button or its key,
// the panel number, changes the view until the next click or the theft. The
// intermediary scene takes the whole column, buttons included.
const VIEWS = { bundle: "4", theft: "2", chains: "3" };

function setView(view) {
  const grid = document.querySelector(".grid");
  for (const name of Object.keys(VIEWS)) {
    grid.classList.toggle(`view-${name}`, name === view);
  }
  document.querySelectorAll("#views button").forEach((button) => {
    button.setAttribute("aria-pressed", String(button.dataset.view === view));
  });
}

function setupViews() {
  document.querySelectorAll("#views button").forEach((button) => {
    button.addEventListener("click", () => setView(button.dataset.view));
  });
  document.addEventListener("keydown", (event) => {
    if (event.ctrlKey || event.altKey || event.metaKey) {
      return; // the browser's own shortcuts stay as they are
    }
    if (document.querySelector(".grid").classList.contains("scene-mitm")) {
      return;
    }
    const view = Object.keys(VIEWS).find((name) => VIEWS[name] === event.key);
    if (view) {
      setView(view);
    }
  });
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
// Santiago 12, panels 2 and 5 with step Santiago 15, panel 6 with step Santiago 16 and
// panels 3 and 4 with step Santiago 17. An event that is not here is ignored.
const handlers = {
  // server_log.jsonl
  registered(event) {
    // A new registration replaces what the user had published, with its counter.
    const object = (value) => (value && typeof value === "object" ? value : {});
    bundle.published.set(event.user, {
      identity: object(event.identity),
      signed: object(event.signed_prekey),
      count: event.one_time_prekeys,
      time: event.time,
    });
    bundle.left.set(event.user, event.one_time_prekeys);
    bundle.requests.set(event.user, []);
    bundle.initials.delete(event.user);
    drawBundle();
  },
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
      warnForged(event); // panel 4 shows only the real bundles
      return;
    }
    if (bundle.owner === null) {
      bundle.owner = event.user;
    }
    bundle.left.set(event.user, event.one_time_prekeys_left);
    if (!bundle.requests.has(event.user)) {
      bundle.requests.set(event.user, []);
    }
    bundle.requests.get(event.user).push({
      by: event.requested_by,
      time: event.time,
      prekeyId: event.one_time_prekey_id ?? null,
    });
    drawBundle();
  },
  stored(event) {
    const list = document.getElementById("timeline");
    const follow = isAtBottom(list);
    document.getElementById("timeline-empty").hidden = true;
    const label = labelFor(event);
    const header = parseHeader(event.header);
    const entry = {
      msgId: event.msg_id,
      from: event.from,
      to: event.to,
      label,
      state: "queued",
      element: addCard(event, label, header),
    };
    if (!header.problem) {
      entry.dh = header.dh;
      entry.n = header.n;
    }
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
    drawChains();
    // Panel 4 draws X3DH from the first initial that reaches each user.
    if (event.initial && typeof event.initial === "object" && !bundle.initials.has(event.to)) {
      bundle.initials.set(event.to, {
        from: event.from,
        initial: event.initial,
        msgId: event.msg_id,
        label,
      });
      drawBundle();
    }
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
    chains.loaded = true;
    drawChains();
    setView("theft");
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
    drawChains();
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
  resetChains();
  resetBundle();
  resetComparison();
  resetMitm();
  setView("bundle");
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
setupViews();
setView("bundle");
loadScript().then(connect);
