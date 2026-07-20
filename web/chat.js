// relay web client — plain JS, no framework, no build step.
// Speaks the same JSON protocol as the terminal client, over WebSocket.
"use strict";

let ws = null;
let myId = null;
let activePeer = null;              // client id we're chatting with
let replyTo = null;                 // {peerId, msgId, body} for a scoped reply
let knownClients = [];
const history = {};                 // peerId -> [{...msg, mine, el}]
const byMsgId = {};                 // msgId -> history entry (for ticks/quotes)
const unreadByPeer = new Map();      // peerId -> Set of visibly unread msg ids
const acknowledgedReadIds = new Set();
let joinFailure = null;

const $ = (id) => document.getElementById(id);
$("server").value = `wss://${location.hostname || "127.0.0.1"}:12001`;

// ---- join flow ------------------------------------------------------------
$("join-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const username = $("username").value.trim();
  const password = $("password").value;
  if (!username) { showJoinError("enter a username"); return; }
  if (!password) { showJoinError("enter a password"); return; }
  const connectButton = $("connect");
  joinFailure = null;
  connectButton.disabled = true;
  connectButton.textContent = "connecting ...";
  $("join-error").hidden = true;
  let socket;
  let authRequest = { type: "AUTH", username, password };
  try {
    socket = new WebSocket($("server").value.trim());
    ws = socket;
  }
  catch (e) { resetJoinButton(); showJoinError(String(e.message || e)); return; }
  socket.addEventListener("open", () => {
    if (socket !== ws) return;
    send(authRequest);
    authRequest = null;
    $("password").value = "";
  });
  socket.addEventListener("message", (ev) => {
    if (socket !== ws) return;
    try { onMessage(JSON.parse(ev.data)); }
    catch (error) {
      const text = `invalid server message: ${error.message || error}`;
      if (myId === null) {
        failJoin(text);
        if (ws?.readyState === WebSocket.OPEN) ws.close();
      } else {
        sysLine(text);
      }
    }
  });
  socket.addEventListener("close", () => {
    if (socket !== ws) return;
    if (myId === null) {
      resetJoinButton();
      if (joinFailure === null) showJoinError("connection closed before joining");
      return;
    }
    showConnectionProblem("connection closed — reconnect to send messages");
  });
  socket.addEventListener("error", () => {
    if (socket !== ws) return;
    if (myId === null) {
      failJoin("connection failed — is the server running? (wss needs the cert accepted: open the https URL once)");
    } else {
      showConnectionProblem("connection failed — reconnect to send messages");
    }
  });
});
function showJoinError(text) { const e = $("join-error"); e.textContent = "! " + text; e.hidden = false; }
function resetJoinButton() {
  const button = $("connect");
  button.disabled = false;
  button.textContent = "connect >";
}

// ---- protocol handling ----------------------------------------------------
function onMessage(msg) {
  switch (msg.type) {
    case "AUTH_SUCCESS":
      myId = msg.id;
      $("me").textContent = myId;
      $("join").hidden = true;
      $("app").hidden = false;
      $("chat").focus();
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
    case "ACK_DELIVERED": setTicks(msg.msg_id, "✓"); break;
    case "ACK_READ":      setTicks(msg.msg_id, "✓✓"); break;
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
}

function showConnectionProblem(text) {
  if (myId === null) { failJoin(text); return; }
  $("signal").textContent = "relay::signal [offline]";
  $("signal").classList.add("error");
  $("input").disabled = true;
  $("composer").querySelector("button").disabled = true;
  sysLine(text);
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
    if (!send({ type: "ACK_READ", msg_id: msgId })) break;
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
    $("peer-head").textContent = "select a client to chat ~";
    $("messages").replaceChildren();
    sysLine(`${departedPeer} left — select another client`);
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
  const entry = { ...msg, el: li };
  (history[peerId] ||= []).push(entry);
  byMsgId[msg.id] = entry;
  if (peerId === activePeer) { $("messages").append(li); scrollToEnd(); }
  else if (!msg.mine) sysLine(`new message from ${msg.from} — click them in the sidebar`);
}

function setTicks(msgId, mark) {
  const entry = byMsgId[msgId];
  if (entry) entry.el.querySelector(".ticks").textContent = ` [${mark}]`;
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
  const msg = { type: "DM", id: makeMessageId(), from: myId,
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

$("exit").addEventListener("click", () => {
  if (ws?.readyState === WebSocket.OPEN) send({ type: "EXIT" });
  ws?.close();
  location.reload();
});
