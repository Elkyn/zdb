const COL = "/workspaces/demo/tasks";
let offline = false;
const serverItems = new Map();
let outbox = loadOutbox();

function loadOutbox() {
  try {
    const parsed = JSON.parse(localStorage.getItem("zdb_kanban_outbox") || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveOutbox() {
  localStorage.setItem("zdb_kanban_outbox", JSON.stringify(outbox));
}

function updateNetBadge() {
  const pill = document.getElementById("netPill");
  const btn = document.getElementById("offlineBtn");
  if (!pill || !btn) return;
  if (offline) {
    pill.textContent = `OFFLINE · ${outbox.length} queued`;
    pill.className = "pill offline";
    btn.textContent = "🌐 Reconnect & Flush";
  } else {
    pill.textContent = outbox.length ? `SYNCING (${outbox.length})…` : "ONLINE · synced";
    pill.className = "pill online";
    btn.textContent = "✈ Go Offline";
  }
}

function createActionButton(label, action, taskPath, targetStatus, isDanger = false) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = isDanger ? "sec danger" : "sec";
  btn.textContent = label;
  btn.dataset.action = action;
  btn.dataset.path = taskPath;
  if (targetStatus) {
    btn.dataset.status = targetStatus;
  }
  return btn;
}

function buildTaskCard(task, currentStatus) {
  const card = document.createElement("div");
  card.className = task.pending ? "task pending" : "task";

  const titleEl = document.createElement("div");
  titleEl.className = "task-title";
  titleEl.textContent = String(task.title || task.path);

  if (task.pending) {
    titleEl.appendChild(document.createTextNode(" "));
    const badge = document.createElement("span");
    badge.className = "offline-badge";
    badge.textContent = "(offline)";
    titleEl.appendChild(badge);
  }

  const actionsEl = document.createElement("div");
  actionsEl.className = "task-actions";

  if (currentStatus !== "todo") {
    actionsEl.appendChild(createActionButton("← Todo", "move", task.path, "todo"));
  }
  if (currentStatus !== "doing") {
    actionsEl.appendChild(createActionButton("Doing", "move", task.path, "doing"));
  }
  if (currentStatus !== "done") {
    actionsEl.appendChild(createActionButton("Done ✓", "move", task.path, "done"));
  }
  actionsEl.appendChild(createActionButton("✕", "delete", task.path, null, true));

  card.appendChild(titleEl);
  card.appendChild(actionsEl);
  return card;
}

function render() {
  const merged = new Map();
  for (const [p, v] of serverItems) merged.set(p, { ...v, pending: false });
  for (const m of outbox) {
    if (m.op === "delete") {
      merged.delete(m.path);
    } else {
      const prev = merged.get(m.path) || {};
      merged.set(m.path, { ...(m.op === "patch" ? prev : {}), ...m.payload, pending: true });
    }
  }
  const cols = { todo: [], doing: [], done: [] };
  for (const [taskPath, data] of merged) {
    const st = Object.prototype.hasOwnProperty.call(cols, data.status) ? data.status : "todo";
    cols[st].push({ path: taskPath, ...data });
  }
  for (const st of ["todo", "doing", "done"]) {
    cols[st].sort((a, b) => (a.priority ?? 99) - (b.priority ?? 99));
    const cntEl = document.getElementById(`cnt-${st}`);
    const colEl = document.getElementById(`col-${st}`);
    if (cntEl) cntEl.textContent = String(cols[st].length);
    if (colEl) {
      const frag = document.createDocumentFragment();
      for (const task of cols[st]) {
        frag.appendChild(buildTaskCard(task, st));
      }
      colEl.replaceChildren(frag);
    }
  }
  updateNetBadge();
}

async function enqueueMutation(op, taskPath, payload) {
  const mut = {
    op,
    path: taskPath,
    payload,
    mutation_id: "kb-" + Date.now() + "-" + Math.random().toString(36).slice(2, 7),
  };
  outbox.push(mut);
  saveOutbox();
  render();
  if (!offline) await flushOutbox();
}

async function flushOutbox() {
  while (!offline && outbox.length > 0) {
    const m = outbox[0];
    try {
      const r = await fetch("/admin/mutate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(m),
      });
      if (!r.ok) break;
      outbox.shift();
      saveOutbox();
    } catch {
      break;
    }
  }
  await syncFromServer();
}

async function syncFromServer() {
  if (offline) return;
  try {
    const r = await fetch("/admin/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        collection: COL,
        order_by: [{ field: "priority", direction: "asc" }],
        limit: 100,
      }),
    });
    if (!r.ok) return;
    const data = await r.json();
    serverItems.clear();
    for (const it of data.items || []) serverItems.set(it.path, it.value);
    if (data.explain) {
      const latPill = document.getElementById("latPill");
      if (latPill) {
        latPill.textContent = `query: ${data.explain.elapsed_us} µs (${data.explain.plan_kind})`;
      }
    }
    render();
  } catch {
    // ignore transient poll failures
  }
}

function addTask() {
  const input = document.getElementById("newTitle");
  if (!input) return;
  const title = input.value.trim();
  if (!title) return;
  input.value = "";
  const id = "t-" + Date.now();
  void enqueueMutation("set", `${COL}/${id}`, {
    title,
    status: "todo",
    priority: serverItems.size + outbox.length + 1,
  });
}

function moveTask(taskPath, status) {
  void enqueueMutation("patch", taskPath, { status });
}

function deleteTask(taskPath) {
  void enqueueMutation("delete", taskPath, null);
}

async function toggleOffline() {
  offline = !offline;
  updateNetBadge();
  if (!offline) await flushOutbox();
}

function initKanban() {
  const offlineBtn = document.getElementById("offlineBtn");
  const addTaskBtn = document.getElementById("addTaskBtn");
  const newTitleInput = document.getElementById("newTitle");
  const board = document.getElementById("board");

  if (offlineBtn) {
    offlineBtn.addEventListener("click", () => {
      void toggleOffline();
    });
  }
  if (addTaskBtn) {
    addTaskBtn.addEventListener("click", () => {
      addTask();
    });
  }
  if (newTitleInput) {
    newTitleInput.addEventListener("keydown", (event) => {
      if (event.key === "Enter") addTask();
    });
  }
  if (board) {
    board.addEventListener("click", (event) => {
      const target = event.target;
      if (!(target instanceof Element)) return;
      const btn = target.closest("button[data-action]");
      if (!(btn instanceof HTMLButtonElement)) return;
      const action = btn.dataset.action;
      const taskPath = btn.dataset.path;
      if (!taskPath) return;
      if (action === "move") {
        const status = btn.dataset.status;
        if (status) moveTask(taskPath, status);
      } else if (action === "delete") {
        deleteTask(taskPath);
      }
    });
  }

  void syncFromServer();
  setInterval(() => {
    void syncFromServer();
  }, 1000);
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initKanban);
  } else {
    initKanban();
  }
}
