// Small additions to the pages. Every page still works without them.
// Served from this site, so the Content-Security-Policy lets it run.

const EYE =
  '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" ' +
  'stroke-width="1.5" aria-hidden="true"><path d="M1 8s2.5-5 7-5 7 5 7 5-2.5 5-7 5-7-5-7-5z"/>' +
  '<circle cx="8" cy="8" r="2.2"/></svg>';
const EYE_SLASH = EYE.replace("</svg>", '<path d="M2 2l12 12"/></svg>');

// An eye button that shows or hides what was typed. A field marked "masked"
// is a text field hidden with CSS (so password managers leave it alone):
// for it the button toggles the class instead of the type.
function addRevealButton(input) {
  const group = document.createElement("div");
  group.className = "input-group";
  input.replaceWith(group);
  group.append(input);

  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn btn-outline-secondary";
  group.append(button);

  const masked = input.classList.contains("masked");
  const isHidden = () => (masked ? input.classList.contains("masked") : input.type === "password");
  const render = () => {
    button.innerHTML = isHidden() ? EYE : EYE_SLASH;
    button.setAttribute("aria-label", isHidden() ? "Show what I typed" : "Hide what I typed");
  };
  button.addEventListener("click", () => {
    if (masked) {
      input.classList.toggle("masked");
    } else {
      input.type = input.type === "password" ? "text" : "password";
    }
    render();
    input.focus();
  });
  render();
}

// A button that clears the chosen file, shown only once a file is chosen.
function addRemoveFileButton(input) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn btn-outline-secondary btn-sm mt-2";
  button.textContent = "Remove file";
  input.after(button);

  const render = () => {
    button.hidden = input.files.length === 0;
    button.textContent = input.files.length > 1 ? "Remove files" : "Remove file";
  };
  button.addEventListener("click", () => {
    input.value = "";
    render();
  });
  input.addEventListener("change", render);
  render();
}

// A Copy button after a new invite code, the two-factor key and the
// operator's revoke command on the duress review. Where
// the page has no clipboard access (plain HTTP), the text is selected
// instead, ready for Ctrl+C.
function addCopyButton(el, text = () => el.textContent.trim(), label = "Copy") {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn btn-outline-secondary btn-sm vs-copy";
  button.setAttribute("aria-live", "polite");
  button.textContent = label;
  el.after(button);

  let timer;
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text());
      button.textContent = "Copied";
    } catch {
      getSelection().selectAllChildren(el);
      button.textContent = "Selected";
    }
    clearTimeout(timer);
    timer = setTimeout(() => (button.textContent = label), 1600);
  });
  return button;
}

// Under the recovery codes: copy all ten, one per line, or print them. The
// page's print style puts only the codes on the sheet.
function addRecoveryActions(list) {
  const lines = () => [...list.querySelectorAll("li")].map((li) => li.textContent.trim()).join("\n");
  const copy = addCopyButton(list, lines, "Copy all");
  const printButton = document.createElement("button");
  printButton.type = "button";
  printButton.className = "btn btn-outline-secondary btn-sm vs-copy";
  printButton.textContent = "Print";
  printButton.addEventListener("click", () => print());
  const actions = document.createElement("div");
  actions.className = "vs-recovery-actions";
  list.after(actions);
  actions.append(copy, printButton);
}

// The upload page's drop area lights up while a file is dragged over it.
function addDropHighlight(input) {
  const on = () => input.classList.add("is-dragover");
  const off = () => input.classList.remove("is-dragover");
  input.addEventListener("dragenter", on);
  input.addEventListener("dragover", on);
  input.addEventListener("dragleave", off);
  input.addEventListener("drop", off);
}

// ASCII art "decrypts": characters taken from the art itself flicker in
// place and settle from left to right. The text keeps its length, so
// nothing on the page moves.
function decrypt(pre) {
  const text = pre.textContent;
  const pool = [...new Set(text.replace(/\s/g, ""))];
  if (pool.length < 2) {
    return;
  }
  const cells = [...text];
  const cols = Math.max(...text.split("\n").map((line) => line.length));
  const settle = [];
  let col = 0;
  for (const c of cells) {
    settle.push(c.trim() ? (col / cols) * 0.7 + Math.random() * 0.3 : 0);
    col = c === "\n" ? 0 : col + 1;
  }
  const noise = (t) =>
    cells.map((c, i) => (t >= settle[i] ? c : pool[(Math.random() * pool.length) | 0])).join("");

  const duration = 750;
  let start;
  let last = 0;
  let finished = false;
  const finish = () => {
    finished = true;
    pre.textContent = text;
  };
  // the art never stays scrambled, even where animation frames stop
  setTimeout(finish, duration + 400);
  pre.textContent = noise(0);
  const frame = (now) => {
    if (finished) {
      return;
    }
    start ??= now;
    const t = (now - start) / duration;
    if (t >= 1) {
      finish();
      return;
    }
    // new noise about 20 times a second: calmer than every frame
    if (now - last >= 50) {
      last = now;
      pre.textContent = noise(t);
    }
    requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}

// the header's wordmark decrypts on the first page of a browser session only
function firstPageOfSession() {
  try {
    if (sessionStorage.getItem("vs-decrypted")) {
      return false;
    }
    sessionStorage.setItem("vs-decrypted", "1");
    return true;
  } catch {
    return false;
  }
}

for (const input of document.querySelectorAll('input[type="password"], input.masked')) {
  addRevealButton(input);
}
for (const input of document.querySelectorAll('input[type="file"]')) {
  addRemoveFileButton(input);
}
for (const input of document.querySelectorAll("input.vs-drop")) {
  addDropHighlight(input);
}
for (const el of document.querySelectorAll(".vs-invite-code")) {
  addCopyButton(el);
}
for (const list of document.querySelectorAll(".vs-recovery")) {
  addRecoveryActions(list);
}
for (const el of document.querySelectorAll(".vs-command")) {
  addCopyButton(el);
}
for (const el of document.querySelectorAll("code")) {
  if (/^[A-Z2-7]{32}$/.test(el.textContent)) {
    addCopyButton(el);
  }
}

// Actions that destroy something ask first: data-confirm on the form, or on
// the button when the form has other actions. Registered before the loading
// line's listener, so the line waits for the answer.
let dialog;
let confirmed = false;

function confirmDialog(question, submitter, onYes) {
  if (!dialog) {
    dialog = document.createElement("dialog");
    dialog.className = "vs-dialog";
    dialog.setAttribute("aria-labelledby", "vs-dialog-question");
    dialog.innerHTML =
      '<p id="vs-dialog-question"></p><div class="vs-dialog-actions">' +
      '<button type="button" class="btn btn-primary">Keep it</button><button type="button"></button></div>';
    document.body.append(dialog);
  }
  const [keep, yes] = dialog.querySelectorAll("button");
  dialog.querySelector("p").textContent = question;
  yes.textContent = submitter.textContent.trim();
  yes.className = submitter.classList.contains("btn-outline-danger")
    ? "btn btn-outline-danger"
    : "btn btn-outline-secondary";
  let answer = false;
  keep.onclick = () => dialog.close();
  yes.onclick = () => {
    answer = true;
    dialog.close();
  };
  // Esc closes it too, through the same event
  dialog.onclose = () => (answer ? onYes() : submitter.focus());
  dialog.showModal();
  keep.focus();
}

document.addEventListener("submit", (e) => {
  const form = e.target;
  const submitter = e.submitter ?? form.querySelector('[type="submit"]');
  const question = submitter?.dataset.confirm ?? form.dataset.confirm;
  if (!question || confirmed) {
    confirmed = false;
    return;
  }
  e.preventDefault();
  confirmDialog(question, submitter, () => {
    confirmed = true;
    form.requestSubmit(submitter);
  });
});

// Several files at once: each goes as its own ordinary upload, one after the
// other, never in parallel (the server checks few passwords at a time).
// Without this script the field takes one file, as the server expects.
function addMultiUpload(form) {
  const input = form.querySelector('input[type="file"]');
  const button = form.querySelector('button[type="submit"]');
  input.multiple = true;
  const status = document.createElement("p");
  status.className = "vs-note mt-3 mb-0";
  status.setAttribute("aria-live", "polite");
  status.hidden = true;
  button.after(status);
  let summary;

  // a message in the flash look, above the form: a line, a list, a line
  const show = (first, items = [], last = "") => {
    summary?.remove();
    const make = (tag, text) => Object.assign(document.createElement(tag), { textContent: text });
    const body = document.createElement("div");
    body.append(make("p", first));
    if (items.length) {
      body.append(document.createElement("ul"));
      body.lastChild.append(...items.map((item) => make("li", item)));
    }
    if (last) {
      body.append(make("p", last));
    }
    summary = document.createElement("div");
    summary.className = "vs-flash";
    summary.setAttribute("role", "status");
    summary.append(body);
    form.before(summary);
  };

  form.addEventListener("submit", async (e) => {
    const files = [...input.files];
    if (files.length < 2) {
      return;
    }
    e.preventDefault();
    if (files.length > 10) {
      show("Choose 10 files or fewer.");
      return;
    }
    summary?.remove();
    button.disabled = true;
    status.hidden = false;
    document.documentElement.classList.add("vs-loading");

    const done = [];
    const refused = [];
    let next = 0;
    while (next < files.length) {
      const file = files[next++];
      status.textContent = `Uploading ${next} of ${files.length}: ${file.name}`;
      const body = new FormData(form);
      body.set("file", file);
      let reason;
      let fatal = false;
      try {
        const r = await fetch(form.action || location.href, { method: "POST", body, redirect: "manual" });
        // in: the server redirects to the new file, its flash waits in the session
        // shortcut: an expired session's redirect to the login page also counts as in, so a mixed run's summary can be wrong; a server marker for fetch would close it
        if (r.type === "opaqueredirect") {
          done.push(file.name);
          continue;
        }
        fatal = r.status === 429;
        // a refused upload's page also shows the earlier "Uploaded" flashes: skip those
        const page = new DOMParser().parseFromString(await r.text(), "text/html");
        const said = page.querySelector(".vs-flash:not(.vs-flash-ok), .vs-lede");
        reason = said?.textContent.trim() || `the server answered ${r.status}`;
      } catch {
        reason = "the connection failed";
        fatal = true;
      }
      refused.push(`${file.name}: ${reason}`);
      // until one file is in, the password is not known to be right, and a
      // wrong one must go only once, as with a single upload
      if (fatal || done.length === 0) {
        break;
      }
    }

    if (refused.length === 0) {
      location.assign(form.dataset.done);
      return;
    }
    const notSent = files.slice(next).map((f) => f.name);
    show(
      done.length ? `Uploaded ${done.length} of ${files.length}: ${done.join(", ")}.` : "Nothing was uploaded.",
      refused,
      notSent.length ? `Not sent: ${notSent.join(", ")}.` : "",
    );
    status.hidden = true;
    button.disabled = false;
    form.querySelector('input[type="password"]').value = "";
    document.documentElement.classList.remove("vs-loading");
  });
}

for (const form of document.querySelectorAll("form[data-done]")) {
  addMultiUpload(form);
}

// While the next page loads, a line grows under the menu (vault.css). A
// download stays on this page, so its form and link are marked
// data-download and left out.
const loading = () => document.documentElement.classList.add("vs-loading");

document.addEventListener("submit", (e) => {
  if (!e.defaultPrevented && !e.target.hasAttribute("data-download")) {
    loading();
  }
});

document.addEventListener("click", (e) => {
  const a = e.target.closest("a[href]");
  if (!a || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) {
    return;
  }
  if (a.target || a.hasAttribute("download") || a.hasAttribute("data-download")) {
    return;
  }
  const url = new URL(a.href, location.href);
  const samePage = url.pathname === location.pathname && url.search === location.search;
  if (url.origin === location.origin && !(samePage && url.hash)) {
    loading();
  }
});

// a page shown again by Back starts without the line
addEventListener("pageshow", (e) => {
  if (e.persisted) {
    document.documentElement.classList.remove("vs-loading");
  }
});

// only for someone looking: not with reduced motion, not in a hidden tab
if (!matchMedia("(prefers-reduced-motion: reduce)").matches && document.visibilityState === "visible") {
  const shown = [...document.querySelectorAll(".vs-banner .vs-ascii")].filter(
    (pre) => pre.getClientRects().length > 0,
  );
  if (shown.length && firstPageOfSession()) {
    shown.forEach(decrypt);
  }
  document.querySelectorAll(".vs-error-art").forEach(decrypt);
}
