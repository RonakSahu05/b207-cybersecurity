"use strict";

const $ = id => document.getElementById(id);
const expiryWarning = document.querySelector(".expiry");
const fields = ["service", "username", "password", "notes"];
// Native maxlength silently cuts a paste short and counts emoji twice.
const limits = {name: 32, master: 256, again: 256, service: 100, username: 254, password: 512, notes: 2000};
for (const [id, limit] of Object.entries(limits)) {
  const input = $(id);
  input.addEventListener("input", () => {
    const tooLong = Array.from(input.value).length > limit;
    input.setCustomValidity(tooLong ? `Use at most ${limit} characters.` : "");
  });
  input.form.addEventListener("reset", () => input.setCustomValidity(""));
}
const minute = 60_000;
let token = "", items = [], editing = null, creating = false, saveReference;
let lockTimer, warningTimer, toastTimer, lockAt, endAt;
let sessionNumber = 0, listRequest = 0, generation = 0, saving = false;

function notice(message) {
  clearTimeout(toastTimer);
  $("toast").textContent = message;
  $("toast").hidden = false;
  toastTimer = setTimeout(() => { $("toast").hidden = true; }, 3500);
}

function conceal(button) {
  button.previousElementSibling.type = "password";
  button.setAttribute("aria-label", "Show password");
  button.classList.remove("visible");
}

function clearEditor() {
  $("editForm").reset();
  conceal($("editor").querySelector(".reveal"));
  $("editError").textContent = "";
  editing = null;
  saveReference = null;
}

function lock(message = "") {
  const old = token;
  sessionNumber++;
  listRequest++;
  token = "";
  clearTimeout(lockTimer);
  clearTimeout(warningTimer);
  $("generator").close();
  $("editor").close();
  $("result").textContent = "";
  clearEditor();
  items = [];
  $("rows").replaceChildren();
  $("query").value = $("account").textContent = $("count").textContent = "";
  $("vaultError").textContent = $("warning").textContent = "";
  $("vault").hidden = $("signout").hidden = $("retry").hidden = true;
  $("welcome").hidden = false;
  $("auth").reset();
  authMode(false);
  $("toast").hidden = true;
  $("authError").textContent = message;
  if (old) {
    const lockedSession = sessionNumber;
    // Tab teardown can interrupt this request. Expiry is enforced by the server too.
    fetch("/api/lock", {
      method: "POST", keepalive: true, credentials: "omit",
      headers: {"Authorization": "Bearer " + old, "Content-Type": "application/json"},
      body: "{}"
    }).then(response => {
      if (!response.ok && response.status !== 401) throw new Error();
    }).catch(() => {
      if (sessionNumber === lockedSession) {
        $("authError").textContent = "This tab is locked. The server didn’t confirm it. Stop KeyVault to end all sessions.";
      }
    });
  }
}

function armLock(sentAt) {
  clearTimeout(lockTimer);
  clearTimeout(warningTimer);
  lockAt = Math.min(sentAt + 10 * minute, endAt);
  expiryWarning.hidden = true;
  warningTimer = setTimeout(() => { expiryWarning.hidden = false; }, lockAt - Date.now() - minute);
  lockTimer = setTimeout(() => lock("Your session ended. Unlock the vault to continue."), lockAt - Date.now());
}

function checkTime() {
  if (!token || Date.now() < lockAt) return true;
  lock("Your session ended. Unlock the vault to continue.");
  return false;
}

async function api(path, method = "GET", data, tag) {
  if (!checkTime()) throw new Error("Vault locked.");
  const session = sessionNumber;
  const headers = {};
  if (token) headers.Authorization = "Bearer " + token;
  if (data) headers["Content-Type"] = "application/json";
  if (tag) headers["If-Match"] = tag;
  const sentAt = Date.now();
  let response, body;
  try {
    response = await fetch("/api/" + path, {
      method, headers, body: JSON.stringify(data), cache: "no-store", credentials: "omit",
      signal: AbortSignal.timeout(15000)
    });
    body = response.status === 204 ? {} : await response.json();
  } catch {
    throw new Error("Couldn’t reach KeyVault. Check the terminal and reload your logins before trying again.");
  }
  if (session !== sessionNumber || !checkTime()) throw new Error("Vault locked.");
  if (response.status === 401 && token) lock("Your session ended. Unlock the vault to continue.");
  if (!response.ok) {
    const error = new Error(body.error || "KeyVault couldn’t finish that request.");
    error.status = response.status;
    throw error;
  }
  if (token) armLock(sentAt);
  return {body, tag: response.headers.get("ETag"), damaged: Number(response.headers.get("X-Unreadable-Logins"))};
}

function authMode(create) {
  creating = create;
  $("repeat").hidden = !create;
  $("again").required = create;
  $("master").minLength = create ? 15 : 1;
  $("master").value = $("again").value = "";
  $("master").setCustomValidity("");
  $("again").setCustomValidity("");
  conceal($("auth").querySelector(".reveal"));
  $("authError").textContent = "";
  $("authTitle").textContent = $("submitAuth").textContent = create ? "Create vault" : "Unlock vault";
  $("authHint").textContent = create
    ? "Pick a name and a password of at least 15 characters. There’s no reset link if you forget it."
    : "First time here? Create a vault below.";
  $("switch").textContent = create ? "I already have a vault" : "Create a new vault";
}

$("switch").onclick = () => authMode(!creating);
$("signout").onclick = () => lock();
window.addEventListener("pagehide", () => lock());
window.addEventListener("focus", checkTime);
document.addEventListener("visibilitychange", () => {
  checkTime();
  if (document.hidden) document.querySelectorAll(".reveal.visible").forEach(conceal);
});

$("auth").onsubmit = async event => {
  event.preventDefault();
  if ($("submitAuth").disabled) return;
  $("authError").textContent = "";
  conceal($("auth").querySelector(".reveal"));
  if (creating && $("master").value !== $("again").value) {
    $("authError").textContent = "The passwords don’t match. Try typing them again.";
    return;
  }
  $("submitAuth").disabled = $("switch").disabled = true;
  const sentAt = Date.now();
  try {
    const {body} = await api(creating ? "register" : "unlock", "POST", {
      name: $("name").value, password: $("master").value
    });
    sessionNumber++;
    token = body.token;
    endAt = sentAt + 8 * 60 * minute;
    armLock(sentAt);
    $("auth").reset();
    $("account").textContent = body.name;
    $("welcome").hidden = true;
    $("vault").hidden = $("signout").hidden = false;
    await refresh();
  } catch (error) {
    $("authError").textContent = error.message;
    if (!creating) {
      $("master").value = "";
      $("master").focus();
    }
  } finally {
    $("submitAuth").disabled = $("switch").disabled = false;
  }
};

async function refresh() {
  const request = ++listRequest;
  $("vaultError").textContent = $("warning").textContent = "";
  $("retry").hidden = true;
  try {
    const {body, damaged} = await api("logins");
    if (request !== listRequest) return;
    items = body;
    if (damaged) {
      $("warning").textContent = "Some logins failed their integrity check and are hidden (" + damaged +
        "). Keep this file and check your backup before making changes.";
    }
    render();
  } catch (error) {
    if (request !== listRequest) return;
    items = [];
    $("rows").replaceChildren();
    $("count").textContent = "Unavailable";
    $("retry").hidden = false;
    $("vaultError").textContent = error.message;
  }
}

$("retry").onclick = refresh;

// Safari needs the clipboard operation to start in the click handler.
async function copyLogin(id) {
  const session = sessionNumber;
  const password = api("logins/" + id).then(result => result.body.password);
  try {
    if (window.ClipboardItem && navigator.clipboard?.write) {
      const text = password.then(value => new Blob([value], {type: "text/plain"}));
      text.catch(() => {}); // Permission can be refused before the browser consumes the promise.
      await navigator.clipboard.write([new ClipboardItem({"text/plain": text})]);
    } else {
      const value = await password;
      await navigator.clipboard.writeText(value);
    }
    if (session === sessionNumber) notice("Password copied. Clear your clipboard when you’re done.");
  } catch {
    try {
      await password;
      if (session === sessionNumber) notice("Couldn’t copy it. Open the login and use the eye button to copy it by hand.");
    } catch (error) {
      if (session !== sessionNumber) return;
      notice(error.message);
      await refresh();
    }
  }
}

function render() {
  if (!$("retry").hidden) return;
  const term = $("query").value.trim().toLowerCase();
  const matches = items.filter(item =>
    [item.service, item.username].some(value => value.toLowerCase().includes(term)));
  $("count").textContent = "Logins (" + matches.length + ")";
  $("rows").replaceChildren();
  if (!matches.length) {
    const message = document.createElement("p");
    message.className = "empty";
    message.textContent = term ? "No matches. Try a service name or an email address."
      : $("warning").textContent ? "No readable logins." : "Choose Add login to save your first password.";
    $("rows").append(message);
  }
  for (const item of matches) {
    const row = $("row").content.cloneNode(true);
    const avatar = row.querySelector(".avatar");
    avatar.textContent = Array.from(item.service)[0].toUpperCase();
    avatar.classList.add("tone" + (item.service.codePointAt(0) % 5));
    row.querySelector("strong").textContent = item.service;
    row.querySelector(".user").textContent = item.username || "—";
    const edit = row.querySelector(".edit");
    const copy = row.querySelector(".copy");
    edit.title = "Edit " + item.service;
    copy.title = "Copy password for " + item.service;
    edit.setAttribute("aria-label", edit.title);
    copy.setAttribute("aria-label", copy.title);
    row.querySelector(".open").onclick = edit.onclick = () => openEditor(item.id);
    copy.onclick = () => copyLogin(item.id);
    $("rows").append(row);
  }
}

$("query").oninput = render;
$("add").onclick = () => openEditor("");
async function openEditor(id) {
  if (!checkTime()) return;
  const session = sessionNumber;
  try {
    const entry = id ? await api("logins/" + id) : null;
    if (!token || $("editor").open || $("generator").open || saving) return;
    clearEditor();
    editing = entry ? {id, tag: entry.tag} : null;
    $("editTitle").textContent = id ? "Edit login" : "Add login";
    $("remove").hidden = !id;
    if (entry) {
      for (const name of fields) $(name).value = entry.body[name];
    } else {
      saveReference = crypto.randomUUID().replaceAll("-", "");
    }
    $("editor").showModal();
  } catch (error) {
    if (token && session === sessionNumber) {
      notice(error.message);
      await refresh();
    }
  }
}

$("editor").onclose = () => {
  if (!$("editor").open) clearEditor();
};
$("editor").oncancel = event => { if (saving) event.preventDefault(); };

async function submitLogin(remove) {
  if (saving || (remove && !editing)) return;
  if (remove && !confirm("Delete this login? You won’t be able to undo it.")) return;
  const session = sessionNumber;
  const data = {};
  if (!remove) {
    for (const id of fields) data[id] = $(id).value;
  }
  saving = true;
  const controls = $("editForm").querySelectorAll("input, button, textarea");
  for (const control of controls) control.disabled = true;
  try {
    if (editing) {
      await api("logins/" + editing.id, remove ? "DELETE" : "PUT", data, editing.tag);
    } else {
      await api("logins", "POST", {...data, request_id: saveReference});
    }
    if (session !== sessionNumber) return;
    $("editor").close();
    $("query").value = "";
    await refresh();
    if (session === sessionNumber) notice(remove ? "Login deleted" : "Login saved");
  } catch (error) {
    if (session !== sessionNumber) return;
    $("editError").textContent = error.message;
    if ([404, 409, 412].includes(error.status)) await refresh();
  } finally {
    saving = false;
    for (const control of controls) control.disabled = false;
  }
}

$("editForm").onsubmit = event => {
  event.preventDefault();
  submitLogin(false);
};
$("remove").onclick = () => submitLogin(true);

async function roll() {
  const request = ++generation;
  $("genError").textContent = $("result").textContent = "";
  $("use").disabled = true;
  try {
    const {body} = await api("generate", "POST", {
      length: Number($("length").value), symbols: $("symbols").checked
    });
    if (request === generation && $("generator").open) {
      $("result").textContent = body.password;
      $("use").disabled = false;
    }
  } catch (error) {
    if (request === generation) $("genError").textContent = error.message;
  }
}

$("suggest").onclick = $("generate").onclick = () => {
  if (!checkTime()) return;
  $("use").textContent = $("editor").open ? "Use password" : "Copy";
  $("generator").showModal();
  roll();
};
$("generator").onclose = () => {
  if ($("generator").open) return;
  generation++;
  $("result").textContent = "";
};
$("roll").onclick = $("symbols").onchange = $("length").onchange = roll;
$("length").oninput = () => {
  generation++;
  $("size").textContent = $("length").value;
  $("use").disabled = true;
};
$("use").onclick = async () => {
  if (!checkTime()) return;
  const request = generation;
  const value = $("result").textContent;
  if ($("editor").open) {
    $("password").value = value;
    $("password").setCustomValidity("");
    conceal($("editor").querySelector(".reveal"));
  } else {
    try {
      await navigator.clipboard.writeText(value);
      if (request !== generation || !$("generator").open) return;
      notice("Password copied. Clear your clipboard when you’re done.");
    } catch {
      if (request !== generation || !$("generator").open) return;
      $("genError").textContent = "Clipboard access is off. Select the password above and copy it by hand.";
      return;
    }
  }
  $("generator").close();
};

for (const button of document.querySelectorAll(".dismiss")) {
  button.onclick = () => button.closest("dialog").close();
}
for (const button of document.querySelectorAll(".reveal")) {
  button.onclick = () => {
    if (!checkTime()) return;
    const input = button.previousElementSibling;
    if (input.type === "text") return conceal(button);
    input.type = "text";
    button.setAttribute("aria-label", "Hide password");
    button.classList.add("visible");
  };
}
