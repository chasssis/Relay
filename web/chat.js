// relay web client — plain JS, no framework, no build step.
// Speaks the same JSON protocol as the terminal client, over WebSocket.
//
// A connection generation owns one socket, the identity it was assigned, the
// roster, and the expected server sequence. The page owns the credentials, the
// reconnect budget, and the message history, all of which outlive a generation.
// A reconnect authenticates a fresh connection and receives a NEW identity, so
// myId and peer ids can change; messages are never resent automatically.
"use strict";

let ws = null;
let myId = null;
let activePeer = null;              // client id we're chatting with
let replyTo = null;                 // {peerId, msgId, body} for a scoped reply
let knownClients = [];
const history = {};                 // peerId -> [{...msg, mine, el}]
const byMsgId = {};                 // msgId -> history entry (for outcomes/quotes)
const unreadByPeer = new Map();      // peerId -> Set of visibly unread msg ids
const acknowledgedReadIds = new Set();
let joinFailure = null;
let expectedServerSeq = 1;
const protocolVersion = 3;

// Credentials live only in page memory: never local/session storage, never a
// URL, never logged, never sent anywhere but the AUTH message itself.
let credentials = null;

// Shared with the terminal client; see docs/architecture.md.
const RECONNECT_DELAYS = [500, 1000, 2000, 4000, 8000, 10000, 10000, 10000];
const RECONNECT_JITTER = 0.2;
const MAX_RECONNECT_ATTEMPTS = RECONNECT_DELAYS.length;
const STABLE_ONLINE_MS = 30000;
// A new connection would fail the same way, so these are never retried.
const FATAL_CODES = new Set(["AUTH_FAILED", "UNSUPPORTED_VERSION"]);
const MAX_PROTOCOL_FAILURES = 2;

let reconnectAttempts = 0;
let onlineSince = null;
let reconnectTimer = null;
let countdownTimer = null;
let protocolFailures = 0;
// Once a session has succeeded the join overlay is hidden, which changes where
// a failure has to be reported for the user to actually see it.
let hasBeenOnline = false;
let recoveryMode = "reconnect";

const outcomeTransitions = {
  PENDING: new Set(["ACCEPTED", "DELIVERED", "READ", "FAILED", "UNKNOWN"]),
  ACCEPTED: new Set(["DELIVERED", "READ", "FAILED", "UNKNOWN"]),
  DELIVERED: new Set(["READ"]),
  READ: new Set(),
  FAILED: new Set(),
  // Client-local and terminal: an explicit retry creates a new message id.
  UNKNOWN: new Set(),
};
// Text labels, not colour or ticks alone.
const outcomeLabels = {
  PENDING: "pending",
  ACCEPTED: "accepted",
  DELIVERED: "✓ delivered",
  READ: "✓✓ read",
  FAILED: "✕ failed",
  UNKNOWN: "? unknown",
};
const RETRYABLE_OUTCOMES = new Set(["FAILED", "UNKNOWN"]);

const $ = (id) => document.getElementById(id);
$("server").value = `wss://${location.hostname || "127.0.0.1"}:12001`;

// Plaintext ws:// is accepted only for a literal loopback host. Remote browser
// operation is wss:// only and gets no dangerous override: the terminal client
// and the benchmark tool have one because an operator runs them deliberately
// on a machine they control, whereas a web page can be opened by anyone and a
// UI toggle to disable transport encryption is an attractive-nuisance control.
// Decided from the RESOLVED url, exactly as the WebSocket constructor resolves
// it. Testing the scheme text instead is a bypass: `new WebSocket()` runs the
// URL parser, which resolves relative references against the page and maps
// http->ws, so "http://host", "//host", "ws:host" and "ws:/host" all become
// plaintext ws:// connections while never matching a /^ws:\/\//  test. The page
// is served over http://localhost:8080, so a protocol-relative URL resolves to
// ws:, not wss:.
function insecureUrlIsAllowed(url) {
  let parsed;
  try { parsed = new URL(String(url || "").trim(), location.href); }
  catch { return false; }              // unparseable fails CLOSED
  if (parsed.protocol === "wss:") return true;
  if (parsed.protocol !== "ws:") return false;   // not a websocket url at all
  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (host === "localhost" || host === "::1") return true;
  // 127.0.0.0/8 — the whole loopback block, not just 127.0.0.1.
  const octets = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  return Boolean(octets)
    && octets.slice(1).every((part) => Number(part) <= 255)
    && Number(octets[1]) === 127;
}

// ---- join flow ------------------------------------------------------------
$("join-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const username = $("username").value.trim();
  const password = $("password").value;
  if (!username) { showJoinError("enter a username"); return; }
  if (!password) { showJoinError("enter a password"); return; }
  joinFailure = null;
  $("connect").disabled = true;
  $("connect").textContent = "connecting ...";
  $("join-error").hidden = true;
  credentials = { username, password };
  // Clear the field the moment the value is captured.
  $("password").value = "";
  reconnectAttempts = 0;
  protocolFailures = 0;
  openConnection();
});

// One generation: a fresh socket, a fresh sequence, a fresh identity.
function openConnection() {
  cancelReconnectTimers();
  expectedServerSeq = 1;
  let serverProtocolFailed = false;
  let settled = false;              // dedupe close/error into one outcome
  let socket;
  setStatus(myId === null ? "connecting" : "reconnecting");
  const target = $("server").value.trim();
  // Checked here rather than at join time: openConnection() re-reads the
  // server field on every reconnect, and the field stays editable while the
  // join panel is visible, so a join-time-only check is bypassable by editing
  // it during backoff.
  if (!insecureUrlIsAllowed(target)) {
    resetJoinButton();
    forgetCredentials();
    setStatus("offline");
    showJoinError(
      "refusing to send your password over an unencrypted ws:// connection to "
      + "a remote host - use wss://. There is deliberately no override here."
    );
    return;
  }
  try {
    socket = new WebSocket(target);
    ws = socket;
  } catch (e) {
    resetJoinButton();
    finishGeneration(true, String(e.message || e));
    return;
  }

  // One physical failure must produce exactly one status line and one event.
  const settle = (retryable, text) => {
    if (socket !== ws || settled) return;
    settled = true;
    finishGeneration(retryable, text);
  };

  socket.addEventListener("open", () => {
    if (socket !== ws) return;
    setStatus("authenticating");
    send({
      type: "AUTH",
      protocol_version: protocolVersion,
      request_id: makeRequestId(),
      username: credentials.username,
      password: credentials.password,
    });
  });
  socket.addEventListener("message", (ev) => {
    if (socket !== ws || serverProtocolFailed) return;
    try { onMessage(JSON.parse(ev.data)); }
    catch (error) {
      const text = `invalid server message: ${error.message || error}`;
      serverProtocolFailed = true;
      protocolFailures += 1;
      if (myId === null) {
        failJoin(text);
      } else {
        sysLine(text);
      }
      if (ws?.readyState === WebSocket.OPEN) socket.close();
      // Repeated server-protocol violations are not worth reconnecting into.
      settle(protocolFailures < MAX_PROTOCOL_FAILURES, text);
    }
  });
  socket.addEventListener("close", () => {
    if (socket !== ws) return;
    settle(true, myId === null && joinFailure === null
      ? "connection closed before joining"
      : "connection closed");
  });
  socket.addEventListener("error", () => {
    if (socket !== ws) return;
    settle(true, myId === null
      ? "connection failed — is the server running? (wss needs the cert accepted: open the https URL once)"
      : "connection failed");
  });
}

// Everything that must happen exactly once when a generation ends.
function finishGeneration(retryable, text) {
  const wasOnline = myId !== null;
  if (onlineSince !== null && Date.now() - onlineSince >= STABLE_ONLINE_MS) {
    reconnectAttempts = 0;          // only a stable session refreshes the budget
  }
  onlineSince = null;
  markInFlightUnknown();
  disableComposing();
  if (wasOnline) {
    sysLine(text);
    // The identity and every peer id were connection-scoped and are now
    // meaningless. Empty the sidebar, but keep the conversation rendered: the
    // page history is the user's only evidence of what happened.
    myId = null;
    knownClients = [];
    $("clients").replaceChildren();
  } else if (joinFailure === null) {
    showJoinError(text);
  }
  if (!retryable || credentials === null) {
    resetJoinButton();
    setStatus("offline", text);
    forgetCredentials();
    if (hasBeenOnline) {
      // The join overlay is hidden behind the chat view once a session has
      // succeeded, so an error rendered there would never be seen. Explain in
      // the conversation and offer a way back rather than dead-ending the page.
      sysLine(joinFailure ?? text);
      offerRecovery("sign-in");
    }
    return;
  }
  scheduleReconnect();
}

// The one recovery control, in the existing status region. "reconnect" reuses
// the credentials already in memory; "sign-in" is for failures that a new
// connection cannot fix, where the user must supply credentials again.
function offerRecovery(mode) {
  recoveryMode = mode;
  const button = $("reconnect");
  button.textContent = mode === "sign-in" ? "sign in again" : "reconnect now";
  button.hidden = false;
}

function scheduleReconnect() {
  if (reconnectAttempts >= MAX_RECONNECT_ATTEMPTS) {
    setStatus("gave-up");
    offerRecovery("reconnect");
    resetJoinButton();
    return;
  }
  const base = RECONNECT_DELAYS[reconnectAttempts];
  reconnectAttempts += 1;
  // Symmetric +/- jitter so many tabs do not reconnect in lockstep.
  const delay = base * (1 + (Math.random() * 2 - 1) * RECONNECT_JITTER);
  let remaining = Math.max(1, Math.round(delay / 1000));
  setStatus("reconnecting-in", remaining);
  countdownTimer = setInterval(() => {
    remaining -= 1;
    if (remaining > 0) setStatus("reconnecting-in", remaining);
  }, 1000);
  reconnectTimer = setTimeout(openConnection, delay);
}

function cancelReconnectTimers() {
  if (reconnectTimer !== null) { clearTimeout(reconnectTimer); reconnectTimer = null; }
  if (countdownTimer !== null) { clearInterval(countdownTimer); countdownTimer = null; }
  $("reconnect").hidden = true;
}

$("reconnect").addEventListener("click", () => {
  $("reconnect").hidden = true;
  if (recoveryMode === "sign-in" || credentials === null) {
    // Return to the join form without discarding the conversation already on
    // screen; #app is only hidden, so the history survives a new sign-in.
    $("join").hidden = false;
    $("app").hidden = true;
    resetJoinButton();
    $("username").focus();
    return;
  }
  reconnectAttempts = 0;
  protocolFailures = 0;
  openConnection();
});

function forgetCredentials() {
  // Dropping the reference is the most a page can do; it cannot scrub memory.
  credentials = null;
}

function setStatus(state, detail) {
  const labels = {
    "connecting": "connecting ...",
    "reconnecting": "reconnecting ...",
    "authenticating": "authenticating ...",
    "online": "online",
    "offline": "offline",
    "gave-up": `gave up after ${MAX_RECONNECT_ATTEMPTS} attempts`,
    "reconnecting-in":
      `reconnecting in ${detail}s (attempt ${reconnectAttempts}/${MAX_RECONNECT_ATTEMPTS})`,
  };
  const signal = $("signal");
  signal.textContent = `relay::signal [${labels[state] || state}]`;
  signal.classList.toggle("error", state === "offline" || state === "gave-up");
  signal.setAttribute("data-state", state);
}

function showJoinError(text) { const e = $("join-error"); e.textContent = "! " + text; e.hidden = false; }
function resetJoinButton() {
  const button = $("connect");
  button.disabled = false;
  button.textContent = "connect >";
}

// ---- protocol handling ----------------------------------------------------
function onMessage(msg) {
  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    throw new Error("server message must be an object");
  }
  if (typeof msg.server_time !== "string" || !msg.server_time.endsWith("Z")) {
    throw new Error("server message has invalid server_time");
  }
  if (!Number.isInteger(msg.server_seq) || msg.server_seq !== expectedServerSeq) {
    throw new Error(`server sequence gap: expected ${expectedServerSeq}`);
  }
  expectedServerSeq += 1;
  switch (msg.type) {
    case "AUTH_SUCCESS":
      myId = msg.id;
      hasBeenOnline = true;
      protocolFailures = 0;
      // The attempt budget is NOT refreshed here: authenticating proves the
      // server is up, not that the connection is stable. Only 30 seconds
      // continuously online refreshes it, in finishGeneration().
      onlineSince = Date.now();
      $("me").textContent = myId;
      $("join").hidden = true;
      $("app").hidden = false;
      $("chat").focus();
      enableComposing();
      setStatus("online");
      break;
    case "AUTH_FAILED":
      failJoin(`${msg.code}: ${msg.detail}`);
      if (ws?.readyState === WebSocket.OPEN) ws.close();
      break;
    case "CLIENT_LIST":
      renderClients(msg.clients.filter((c) => c !== myId));
      break;
    case "DM":
      recordMessage(msg.from, { ...msg, mine: false });
      queueReadReceipt(msg.from, msg.id);
      break;
    case "DM_OUTCOME": setOutcome(msg); break;
    // Answered on the receiver path so liveness never waits for user input.
    case "PING": send({ type: "PONG", ping_id: msg.ping_id }); break;
    case "ERROR":
      if (myId === null) {
        failJoin(`${msg.code}: ${msg.detail}`);
        if (ws?.readyState === WebSocket.OPEN) ws.close();
      } else {
        sysLine(`${msg.code}: ${msg.detail}`);
      }
      break;
  }
}
function send(obj) {
  if (!ws || ws.readyState !== WebSocket.OPEN) {
    showConnectionProblem("not connected — reconnect to send messages");
    return false;
  }
  try {
    ws.send(JSON.stringify(obj));
    return true;
  } catch (error) {
    const detail = error?.name === "InvalidStateError"
      ? "connection is not ready — reconnect to send messages"
      : `could not send: ${error?.message || error}`;
    showConnectionProblem(detail);
    return false;
  }
}

function failJoin(text) {
  joinFailure = text;
  resetJoinButton();
  showJoinError(text);
  if (FATAL_CODES.has(String(text).split(":")[0])) forgetCredentials();
}

function showConnectionProblem(text) {
  if (myId === null) { failJoin(text); return; }
  setStatus("offline", text);
  disableComposing();
  sysLine(text);
}

function disableComposing() {
  $("input").disabled = true;
  $("composer").querySelector("button").disabled = true;
}

function enableComposing() {
  $("input").disabled = false;
  $("composer").querySelector("button").disabled = false;
}

// A lost connection makes every in-flight DM indeterminate. It is never resent.
function markInFlightUnknown() {
  for (const entry of Object.values(byMsgId)) {
    if (entry.mine && outcomeTransitions[entry.outcome]?.has("UNKNOWN")) {
      entry.outcome = "UNKNOWN";
      paintOutcome(entry);
    }
  }
}

// Read means rendered in the selected conversation while the page is visible.
function queueReadReceipt(peerId, msgId) {
  if (acknowledgedReadIds.has(msgId)) return;
  if (!unreadByPeer.has(peerId)) unreadByPeer.set(peerId, new Set());
  unreadByPeer.get(peerId).add(msgId);
  flushReadReceipts(peerId);
}

function flushReadReceipts(peerId) {
  if (peerId !== activePeer || document.visibilityState !== "visible") return;
  const pending = unreadByPeer.get(peerId);
  if (!pending) return;
  for (const msgId of [...pending]) {
    if (!send({ type: "ACK_READ", request_id: makeRequestId(), msg_id: msgId })) break;
    pending.delete(msgId);
    acknowledgedReadIds.add(msgId);
  }
  if (pending.size === 0) unreadByPeer.delete(peerId);
}

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && activePeer) {
    flushReadReceipts(activePeer);
  }
});

// ---- rendering ------------------------------------------------------------
function renderClients(ids) {
  knownClients = ids;
  const ul = $("clients");
  ul.replaceChildren(...ids.map((id) => {
    const li = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = id;
    const selected = id === activePeer;
    button.classList.toggle("active", selected);
    button.setAttribute("aria-pressed", String(selected));
    button.addEventListener("click", () => selectPeer(id));
    li.append(button);
    return li;
  }));
  if (activePeer && !ids.includes(activePeer)) {
    const departedPeer = activePeer;
    activePeer = null;
    clearReply();
    unreadByPeer.delete(departedPeer);
    $("peer-head").textContent = `:: ${departedPeer} left — select a client to chat ~`;
    // The conversation stays on screen. Peer ids are connection-scoped, so
    // every reconnect retires the old id; wiping here would destroy the page
    // history — including failed/unknown messages and their retry controls,
    // which are the user's only evidence of what happened.
    sysLine(`${departedPeer} left — select another client to keep chatting`);
  }
}

function selectPeer(id) {
  if (id !== activePeer) clearReply();
  activePeer = id;
  $("peer-head").textContent = `:: chatting with ${id}`;
  renderClients(knownClients);
  $("messages").replaceChildren();
  (history[id] || []).forEach((entry) => $("messages").append(entry.el));
  scrollToEnd();
  flushReadReceipts(id);
  $("input").focus();
}

function recordMessage(peerId, msg) {
  const li = document.createElement("li");
  li.className = msg.mine ? "me" : "them";
  if (msg.reply_to && byMsgId[msg.reply_to]) {
    const q = document.createElement("span");
    q.className = "quote";
    q.textContent = "↪ " + byMsgId[msg.reply_to].body.slice(0, 80);
    li.append(q);
  }
  const meta = document.createElement("span");
  meta.className = "meta";
  meta.textContent = msg.mine ? `you ` : `${msg.from} `;
  if (msg.mine) {
    const ticks = document.createElement("span");
    ticks.className = "ticks";
    meta.append(ticks);
  }
  li.append(meta, document.createTextNode(msg.body));
  if (!msg.mine) {
    li.title = "click to reply";
    li.tabIndex = 0;
    li.setAttribute("role", "button");
    li.addEventListener("click", () => startReply(peerId, msg));
    li.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        startReply(peerId, msg);
      }
    });
  }
  const entry = {
    ...msg,
    el: li,
    peerId,
    outcome: msg.mine ? "PENDING" : null,
  };
  (history[peerId] ||= []).push(entry);
  byMsgId[msg.id] = entry;
  if (msg.mine) paintOutcome(entry);
  if (peerId === activePeer) { $("messages").append(li); scrollToEnd(); }
  else if (!msg.mine) sysLine(`new message from ${msg.from} — click them in the sidebar`);
}

function setOutcome(msg) {
  const entry = byMsgId[msg.msg_id];
  if (!entry) return;
  const previous = entry.outcome;
  const duplicateRejection = msg.outcome === "FAILED"
    && msg.code === "DUPLICATE_MESSAGE_ID"
    && previous !== null
    && previous !== "PENDING";
  if (duplicateRejection) {
    sysLine(`${msg.code}: ${msg.detail} (message remains ${previous.toLowerCase()})`);
    return;
  }
  if (!outcomeTransitions[previous]?.has(msg.outcome)) return;
  entry.outcome = msg.outcome;
  entry.failureCode = msg.code || null;
  paintOutcome(entry);
  if (msg.outcome === "FAILED") sysLine(`${msg.code}: ${msg.detail}`);
}

// Every outgoing message shows a visible state label, plus a retry control
// whenever the message can still be resent under a new id.
function paintOutcome(entry) {
  const ticks = entry.el.querySelector(".ticks");
  if (!ticks) return;
  const label = outcomeLabels[entry.outcome] || entry.outcome;
  ticks.textContent = ` [${label}]`;
  ticks.setAttribute("data-outcome", entry.outcome);
  const existing = entry.retryButton;
  if (!RETRYABLE_OUTCOMES.has(entry.outcome)) {
    if (existing) { existing.remove?.(); entry.retryButton = null; }
    return;
  }
  if (existing) return;
  const button = document.createElement("button");
  button.type = "button";
  button.className = "retry";
  button.textContent = "retry";
  button.setAttribute(
    "aria-label", `Resend message as a new message: ${entry.body}`
  );
  button.addEventListener("click", () => retryMessage(entry));
  entry.retryButton = button;
  entry.el.append(button);
}

// A retry is always a new message, never a resend of the original id.
function retryMessage(entry) {
  if (!RETRYABLE_OUTCOMES.has(entry.outcome)) return;
  if (!knownClients.includes(entry.to)) {
    // Recipient ids are connection-scoped: after a reconnect the old id may
    // belong to nobody, or to somebody else. Never guess a target.
    $("input").value = entry.body;
    sysLine(`${entry.to} is not connected now — pick a current client, then send`);
    $("input").focus();
    return;
  }
  const msg = {
    type: "DM", id: makeMessageId(), to: entry.to, body: entry.body,
    reply_to: null,
  };
  if (!send(msg)) return;
  recordMessage(entry.to, { ...msg, mine: true });
}

function sysLine(text) {
  const li = document.createElement("li");
  li.className = "sys";
  li.textContent = `~ ${text}`;
  $("messages").append(li);
  scrollToEnd();
}
function scrollToEnd() { const m = $("messages"); m.scrollTop = m.scrollHeight; }

// ---- composing ------------------------------------------------------------
function startReply(peerId, msg) {
  if (peerId !== activePeer) return;
  replyTo = { peerId, msgId: msg.id, body: msg.body };
  $("reply-quote").textContent = msg.body.slice(0, 60);
  $("reply-bar").hidden = false;
  $("input").focus();
}
$("cancel-reply").addEventListener("click", () => {
  clearReply();
});

function clearReply() {
  replyTo = null;
  $("reply-bar").hidden = true;
}

$("composer").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const body = $("input").value.trim();
  if (!body) return;
  if (!activePeer) { sysLine("pick someone in the sidebar first"); return; }
  const msg = { type: "DM", id: makeMessageId(),
                to: activePeer, body,
                reply_to: replyTo?.peerId === activePeer ? replyTo.msgId : null };
  if (!send(msg)) return;
  recordMessage(activePeer, { ...msg, mine: true });
  $("input").value = "";
  clearReply();
});

function makeMessageId() {
  return globalThis.crypto?.randomUUID?.()
    ?? `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}
function makeRequestId() { return makeMessageId(); }

$("exit").addEventListener("click", () => {
  cancelReconnectTimers();
  forgetCredentials();
  if (ws?.readyState === WebSocket.OPEN) {
    send({ type: "EXIT", request_id: makeRequestId() });
  }
  ws?.close();
  location.reload();
});
