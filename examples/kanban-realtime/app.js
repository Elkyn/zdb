import { ZdbClient } from "/sdk/client.ts";
import { OfflineZdbClient } from "/sdk/offline/index.ts";
import {
  CARDS_COLLECTION,
  STATUSES,
  cardsCollection,
  ensureKanbanIndexes,
  formatPlanKind,
  getCardIdFromPath,
  withAutoIndex,
} from "/kanban-db.ts";

const wsProto = window.location.protocol === "https:" ? "wss:" : "ws:";
const WS_URL = `${wsProto}//${window.location.host}/ws`;

// Real @zdb/sdk native binary WebSocket transport + Offline-first client (IndexedDB cache + outbox + 0ms RAM mirror)
const transport = new ZdbClient({
  url: WS_URL,
  autoReconnect: false,
});

const db = new OfflineZdbClient({
  transport,
  storageDbName: "zdb_kanban_realtime_v2",
  online: false,
  autoReconnect: {
    enabled: true,
    initialDelayMs: 400,
    maxDelayMs: 5000,
  },
  onResync: (ev) => {
    showToast(`Resynced ${ev.resyncedRecordsCount} cards (${ev.reason})`, "ok");
  },
  onOutboxReject: (ev) => {
    showToast(`Mutation rejected (${ev.code}): ${ev.message}`, "warn");
  },
});

const state = {
  cards: [],
  source: "cache",
  revision: 0n,
  pendingWrites: false,
  manualOffline: false,
  filterPriority: "all",
  filterAssignee: "all",
  search: "",
  draggedCardId: null,
};

let unsubWatch = null;
let watchGeneration = 0;

function showToast(message, variant = "ok") {
  const wrap = document.getElementById("toastWrap");
  if (!wrap) return;
  const el = document.createElement("div");
  el.className = `toast ${variant}`;
  el.textContent = message;
  wrap.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, 3200);
}

function updateConnectionUi() {
  const connPill = document.getElementById("connPill");
  const connText = document.getElementById("connText");
  const outboxPill = document.getElementById("outboxPill");
  const offlineBtn = document.getElementById("offlineBtn");
  const revPill = document.getElementById("revPill");

  const pendingCount = db.getOutbox().getPending().length;
  const connState = db.connectionState;

  if (connPill && connText) {
    if (state.manualOffline) {
      connPill.className = "pill offline";
      connText.textContent = "OFFLINE (simulated)";
    } else if (connState === "connected") {
      connPill.className = "pill connected";
      connText.textContent = "CONNECTED · live WS";
    } else if (connState === "reconnecting") {
      connPill.className = "pill reconnecting";
      connText.textContent = "RECONNECTING…";
    } else if (connState === "connecting") {
      connPill.className = "pill connecting";
      connText.textContent = "CONNECTING…";
    } else {
      connPill.className = "pill disconnected";
      connText.textContent = "OFFLINE";
    }
  }

  if (outboxPill) {
    outboxPill.textContent = pendingCount > 0 ? `outbox: ${pendingCount} queued` : "outbox: 0";
    outboxPill.className = pendingCount > 0 ? "pill outbox-active" : "pill";
  }

  if (offlineBtn) {
    if (state.manualOffline) {
      offlineBtn.textContent = "🌐 Reconnect & Sync";
      offlineBtn.className = "sec warn";
    } else {
      offlineBtn.textContent = "✈ Go Offline";
      offlineBtn.className = "sec";
    }
  }

  if (revPill) {
    const mode = state.pendingWrites ? "cache · optimistic" : state.source;
    revPill.textContent = `rev: ${state.revision.toString()} · ${mode}`;
  }
}

function updateQuerySummary() {
  const el = document.getElementById("querySummary");
  if (!el) return;
  const parts = [`watch: ${CARDS_COLLECTION}`];
  if (state.filterPriority !== "all") parts.push(`where(priority == "${state.filterPriority}")`);
  if (state.filterAssignee !== "all") parts.push(`where(assignee == "${state.filterAssignee}")`);
  parts.push("orderBy(order asc)");
  el.textContent = parts.join(" · ");
}

function buildFilteredQuery(target) {
  let q = target;
  if (state.filterPriority !== "all") {
    q = q.where("priority", "==", state.filterPriority);
  }
  if (state.filterAssignee !== "all") {
    q = q.where("assignee", "==", state.filterAssignee);
  }
  return q.orderBy("order", "asc");
}

async function refreshExplainBadge() {
  const pill = document.getElementById("explainPill");
  if (!pill) return;
  if (!db.isOnline()) {
    pill.textContent = "explain: local RAM mirror (0ms)";
    return;
  }
  try {
    const report = await withAutoIndex(
      transport,
      () => buildFilteredQuery(cardsCollection(transport)).explain(),
      (indexName) => showToast(`Auto-created missing index: ${indexName}`, "ok"),
    );
    const plan = formatPlanKind(report.planKind);
    const idxPart = report.indexName ? ` · ${report.indexName}` : "";
    pill.textContent = `explain: ${plan}${idxPart} · ${report.elapsedUs.toString()} µs`;
  } catch {
    pill.textContent = "explain: local cache";
  }
}

async function restartLiveWatch() {
  const gen = ++watchGeneration;
  updateQuerySummary();

  if (unsubWatch) {
    const prev = unsubWatch;
    unsubWatch = null;
    try {
      await prev();
    } catch {
      // ignore teardown error if already offline
    }
  }
  if (gen !== watchGeneration) return;

  // Ensure any needed index exists before subscribing when online
  if (db.isOnline()) {
    await refreshExplainBadge();
  }
  if (gen !== watchGeneration) return;

  // Live query via native WebSocket SUBSCRIBE_REQ + local 0ms ReactiveMirror overlay (ZERO polling!)
  const query = buildFilteredQuery(db.at(CARDS_COLLECTION));
  const unsub = await query.watch((env) => {
    if (gen !== watchGeneration) return;
    state.cards = Array.isArray(env.data) ? env.data : [];
    state.source = env.source;
    state.revision = env.revision;
    state.pendingWrites = env.pendingWrites;
    renderBoard();
  });

  if (gen !== watchGeneration) {
    await unsub().catch(() => {});
    return;
  }
  unsubWatch = unsub;
}

function createActionBtn(label, action, cardId, extra = {}) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = extra.danger ? "sec danger" : "sec";
  btn.textContent = label;
  btn.dataset.action = action;
  btn.dataset.cardId = cardId;
  if (extra.status) btn.dataset.status = extra.status;
  return btn;
}

function buildCardElement(rec, pendingPaths) {
  const card = rec.payload || {};
  const cardId = getCardIdFromPath(rec.path);
  const status = STATUSES.includes(card.status) ? card.status : "todo";
  const priority = card.priority || "medium";
  const assignee = card.assignee || "alice";
  const isPending = pendingPaths.has(rec.path);

  const el = document.createElement("article");
  el.className = isPending ? "card pending" : "card";
  el.draggable = true;
  el.dataset.cardId = cardId;
  el.dataset.path = rec.path;

  el.addEventListener("dragstart", (ev) => {
    state.draggedCardId = cardId;
    el.classList.add("dragging");
    if (ev.dataTransfer) {
      ev.dataTransfer.effectAllowed = "move";
      ev.dataTransfer.setData("text/plain", cardId);
    }
  });
  el.addEventListener("dragend", () => {
    state.draggedCardId = null;
    el.classList.remove("dragging");
    for (const colEl of document.querySelectorAll(".col.drag-over")) {
      colEl.classList.remove("drag-over");
    }
  });

  const top = document.createElement("div");
  top.className = "card-top";
  const titleEl = document.createElement("div");
  titleEl.className = "card-title";
  titleEl.textContent = String(card.title || cardId);
  top.appendChild(titleEl);
  el.appendChild(top);

  if (card.description) {
    const descEl = document.createElement("p");
    descEl.className = "card-desc";
    descEl.textContent = String(card.description);
    el.appendChild(descEl);
  }

  const meta = document.createElement("div");
  meta.className = "card-meta";

  const prioBadge = document.createElement("span");
  prioBadge.className = `badge prio-${priority}`;
  prioBadge.textContent = String(priority);
  meta.appendChild(prioBadge);

  const assigneeBadge = document.createElement("span");
  assigneeBadge.className = "badge assignee";
  assigneeBadge.textContent = `@${assignee}`;
  meta.appendChild(assigneeBadge);

  if (isPending) {
    const qBadge = document.createElement("span");
    qBadge.className = "badge queued";
    qBadge.textContent = "queued offline";
    meta.appendChild(qBadge);
  }
  el.appendChild(meta);

  const actions = document.createElement("div");
  actions.className = "card-actions";

  const moveBtns = document.createElement("div");
  moveBtns.className = "card-move-btns";
  if (status !== "todo") moveBtns.appendChild(createActionBtn("← Todo", "move", cardId, { status: "todo" }));
  if (status !== "doing") moveBtns.appendChild(createActionBtn("Doing", "move", cardId, { status: "doing" }));
  if (status !== "done") moveBtns.appendChild(createActionBtn("Done ✓", "move", cardId, { status: "done" }));

  const editBtns = document.createElement("div");
  editBtns.className = "card-edit-btns";
  editBtns.appendChild(createActionBtn("Edit", "edit", cardId));
  editBtns.appendChild(createActionBtn("✕", "delete", cardId, { danger: true }));

  actions.appendChild(moveBtns);
  actions.appendChild(editBtns);
  el.appendChild(actions);

  return el;
}

function renderBoard() {
  const pendingPaths = new Set(db.getOutbox().getPending().map((entry) => entry.path));
  const needle = state.search.trim().toLowerCase();

  const cols = { todo: [], doing: [], done: [] };
  for (const rec of state.cards) {
    if (!rec || rec.deleted || !rec.payload) continue;
    if (needle) {
      const hay = `${rec.payload.title || ""} ${rec.payload.description || ""} ${rec.payload.assignee || ""}`.toLowerCase();
      if (!hay.includes(needle)) continue;
    }
    const status = STATUSES.includes(rec.payload.status) ? rec.payload.status : "todo";
    cols[status].push(rec);
  }

  for (const st of STATUSES) {
    const cntEl = document.getElementById(`cnt-${st}`);
    const listEl = document.getElementById(`col-${st}`);
    if (cntEl) cntEl.textContent = String(cols[st].length);
    if (!listEl) continue;

    if (cols[st].length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "Drop a card here or add one above";
      listEl.replaceChildren(empty);
      continue;
    }

    const frag = document.createDocumentFragment();
    for (const rec of cols[st]) {
      frag.appendChild(buildCardElement(rec, pendingPaths));
    }
    listEl.replaceChildren(frag);
  }

  updateConnectionUi();
}

function nextCardOrder() {
  let maxOrder = 0;
  for (const rec of state.cards) {
    const ord = Number(rec.payload?.order ?? 0);
    if (ord > maxOrder) maxOrder = ord;
  }
  return maxOrder + 1;
}

async function createCard(input) {
  const cardId = `card-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
  const cards = cardsCollection(db);
  await cards.doc(cardId).set({
    title: input.title,
    description: input.description,
    status: input.status,
    priority: input.priority,
    assignee: input.assignee,
    order: nextCardOrder(),
    updatedAt: Date.now(),
  });
  updateConnectionUi();
}

async function moveCard(cardId, nextStatus) {
  try {
    const cards = cardsCollection(db);
    await cards.doc(cardId).patch({
      status: nextStatus,
      updatedAt: Date.now(),
    });
    updateConnectionUi();
  } catch (err) {
    showToast(`Failed to move card: ${err instanceof Error ? err.message : String(err)}`, "warn");
  }
}

async function editCard(cardId, updates) {
  try {
    const cards = cardsCollection(db);
    await cards.doc(cardId).patch({
      ...updates,
      updatedAt: Date.now(),
    });
    updateConnectionUi();
  } catch (err) {
    showToast(`Failed to update card: ${err instanceof Error ? err.message : String(err)}`, "warn");
  }
}

async function deleteCard(cardId) {
  try {
    const cards = cardsCollection(db);
    await cards.doc(cardId).delete();
    updateConnectionUi();
  } catch (err) {
    showToast(`Failed to delete card: ${err instanceof Error ? err.message : String(err)}`, "warn");
  }
}

function openEditModal(cardId) {
  const rec = state.cards.find((r) => getCardIdFromPath(r.path) === cardId);
  const dialog = document.getElementById("editDialog");
  if (!rec || !rec.payload || !(dialog instanceof HTMLDialogElement)) return;

  document.getElementById("editCardId").value = cardId;
  document.getElementById("editTitle").value = rec.payload.title || "";
  document.getElementById("editDesc").value = rec.payload.description || "";
  document.getElementById("editStatus").value = rec.payload.status || "todo";
  document.getElementById("editPriority").value = rec.payload.priority || "medium";
  document.getElementById("editAssignee").value = rec.payload.assignee || "alice";
  dialog.showModal();
}

async function toggleOfflineMode() {
  if (!state.manualOffline) {
    state.manualOffline = true;
    await db.simulateOffline();
    await transport.close().catch(() => {});
    updateConnectionUi();
    await refreshExplainBadge();
    showToast("Offline mode active — edits queue in IndexedDB with 0ms UI updates", "warn");
  } else {
    state.manualOffline = false;
    updateConnectionUi();
    try {
      const report = await db.reconnect();
      await ensureKanbanIndexes(transport);
      await refreshExplainBadge();
      const acked = report.drain.acked.length;
      const pulled = report.pulledEventsCount;
      showToast(`Reconnected! Flushed ${acked} queued write(s), pulled ${pulled} delta(s)`, "ok");
    } catch (err) {
      state.manualOffline = false;
      showToast(`Reconnect failed: ${err instanceof Error ? err.message : String(err)}`, "warn");
      db.scheduleAutoReconnect();
    }
    updateConnectionUi();
  }
}

function bindDomEvents() {
  const addForm = document.getElementById("addCardForm");
  if (addForm) {
    addForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const titleEl = document.getElementById("newTitle");
      const descEl = document.getElementById("newDesc");
      const prioEl = document.getElementById("newPriority");
      const assigneeEl = document.getElementById("newAssignee");
      const statusEl = document.getElementById("newStatus");
      const title = titleEl.value.trim();
      const description = descEl.value.trim();
      if (!title) return;
      titleEl.value = "";
      descEl.value = "";
      try {
        await createCard({
          title,
          description,
          priority: prioEl.value,
          assignee: assigneeEl.value,
          status: statusEl.value,
        });
      } catch (err) {
        showToast(`Failed to create card: ${err instanceof Error ? err.message : String(err)}`, "warn");
      }
    });
  }

  const offlineBtn = document.getElementById("offlineBtn");
  if (offlineBtn) {
    offlineBtn.addEventListener("click", () => {
      void toggleOfflineMode();
    });
  }

  const filterPriority = document.getElementById("filterPriority");
  const filterAssignee = document.getElementById("filterAssignee");
  const searchInput = document.getElementById("searchInput");
  const clearFiltersBtn = document.getElementById("clearFiltersBtn");

  if (filterPriority) {
    filterPriority.addEventListener("change", () => {
      state.filterPriority = filterPriority.value;
      void restartLiveWatch();
    });
  }
  if (filterAssignee) {
    filterAssignee.addEventListener("change", () => {
      state.filterAssignee = filterAssignee.value;
      void restartLiveWatch();
    });
  }
  if (searchInput) {
    searchInput.addEventListener("input", () => {
      state.search = searchInput.value;
      renderBoard();
    });
  }
  if (clearFiltersBtn) {
    clearFiltersBtn.addEventListener("click", () => {
      state.filterPriority = "all";
      state.filterAssignee = "all";
      state.search = "";
      if (filterPriority) filterPriority.value = "all";
      if (filterAssignee) filterAssignee.value = "all";
      if (searchInput) searchInput.value = "";
      void restartLiveWatch();
    });
  }

  // Board click delegation (move / edit / delete)
  const board = document.getElementById("board");
  if (board) {
    board.addEventListener("click", (ev) => {
      const target = ev.target;
      if (!(target instanceof Element)) return;
      const btn = target.closest("button[data-action]");
      if (!(btn instanceof HTMLButtonElement)) return;
      const action = btn.dataset.action;
      const cardId = btn.dataset.cardId;
      if (!cardId) return;
      if (action === "move" && btn.dataset.status) {
        void moveCard(cardId, btn.dataset.status);
      } else if (action === "edit") {
        openEditModal(cardId);
      } else if (action === "delete") {
        void deleteCard(cardId);
      }
    });
  }

  // Drag & Drop between Kanban columns
  for (const colEl of document.querySelectorAll(".col[data-col]")) {
    colEl.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      if (ev.dataTransfer) ev.dataTransfer.dropEffect = "move";
      colEl.classList.add("drag-over");
    });
    colEl.addEventListener("dragleave", (ev) => {
      if (!colEl.contains(ev.relatedTarget)) {
        colEl.classList.remove("drag-over");
      }
    });
    colEl.addEventListener("drop", (ev) => {
      ev.preventDefault();
      colEl.classList.remove("drag-over");
      const targetStatus = colEl.dataset.col;
      const cardId = ev.dataTransfer?.getData("text/plain") || state.draggedCardId;
      if (cardId && targetStatus) {
        void moveCard(cardId, targetStatus);
      }
    });
  }

  // Edit dialog events
  const editDialog = document.getElementById("editDialog");
  const editForm = document.getElementById("editCardForm");
  const cancelEditBtn = document.getElementById("cancelEditBtn");
  if (cancelEditBtn && editDialog instanceof HTMLDialogElement) {
    cancelEditBtn.addEventListener("click", () => editDialog.close());
  }
  if (editForm && editDialog instanceof HTMLDialogElement) {
    editForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const cardId = document.getElementById("editCardId").value;
      const title = document.getElementById("editTitle").value.trim();
      if (!cardId || !title) return;
      editDialog.close();
      await editCard(cardId, {
        title,
        description: document.getElementById("editDesc").value.trim(),
        status: document.getElementById("editStatus").value,
        priority: document.getElementById("editPriority").value,
        assignee: document.getElementById("editAssignee").value,
      });
    });
  }

  // Browser online/offline lifecycle hooks
  window.addEventListener("online", () => {
    if (!state.manualOffline && !db.isOnline()) {
      void db.reconnect().then(() => refreshExplainBadge()).catch(() => {});
    }
  });
}

async function boot() {
  bindDomEvents();
  db.onConnectionStateChange(() => {
    updateConnectionUi();
    if (db.connectionState === "connected") {
      void refreshExplainBadge();
    }
  });

  await db.init();
  updateConnectionUi();

  try {
    await db.connect();
    await ensureKanbanIndexes(transport);
    // Drain any queued mutations left in IndexedDB from a previous offline session
    if (db.getOutbox().hasPending()) {
      const report = await db.reconnect();
      if (report.drain.acked.length > 0) {
        showToast(`Synced ${report.drain.acked.length} persisted offline mutation(s)`, "ok");
      }
    }
  } catch {
    showToast("Server unreachable — running offline from IndexedDB cache", "warn");
    db.scheduleAutoReconnect();
  }

  await restartLiveWatch();
  updateConnectionUi();
}

void boot();
