import {
  ErrorCode,
  HemefoxClient,
  ZdbError,
  type EnsureIndexInput,
  type IndexDef,
  type ZdbCollectionRef,
} from "../../sdks/typescript/src/client.ts";

export type CardStatus = "todo" | "doing" | "done";
export type CardPriority = "urgent" | "high" | "medium" | "low";

export interface KanbanCard {
  title: string;
  description: string;
  status: CardStatus;
  priority: CardPriority;
  assignee: string;
  order: number;
  updatedAt: number;
}

export const CARDS_COLLECTION = "/boards/main/cards";
export const CARDS_COLLECTION_PATTERN = "/boards/$boardId/cards/$cardId";

export const STATUSES: readonly CardStatus[] = ["todo", "doing", "done"];
export const PRIORITIES: readonly CardPriority[] = ["urgent", "high", "medium", "low"];
export const ASSIGNEES: readonly string[] = ["alice", "bob", "carol", "dave"];

export const KANBAN_INDEXES: readonly EnsureIndexInput[] = [
  {
    name: "cards_order_asc",
    collectionPattern: CARDS_COLLECTION_PATTERN,
    fields: [{ name: "order", direction: "asc" }],
  },
  {
    name: "cards_priority_order",
    collectionPattern: CARDS_COLLECTION_PATTERN,
    fields: [
      { name: "priority", direction: "asc" },
      { name: "order", direction: "asc" },
    ],
  },
  {
    name: "cards_assignee_order",
    collectionPattern: CARDS_COLLECTION_PATTERN,
    fields: [
      { name: "assignee", direction: "asc" },
      { name: "order", direction: "asc" },
    ],
  },
];

export const SEED_CARDS: ReadonlyArray<{ id: string; card: Omit<KanbanCard, "updatedAt"> }> = [
  {
    id: "card-1",
    card: {
      title: "Connect the board to Hemefox",
      description: "Replace HTTP polling with native binary WebSocket .watch() live queries.",
      status: "done",
      priority: "high",
      assignee: "alice",
      order: 1,
    },
  },
  {
    id: "card-2",
    card: {
      title: "Enable auto-index provisioning",
      description: "Use client.ensureIndex() and catch INDEX_REQUIRED with err.suggestedIndex.",
      status: "done",
      priority: "medium",
      assignee: "bob",
      order: 2,
    },
  },
  {
    id: "card-3",
    card: {
      title: "Drag cards while Offline",
      description: "Toggle Go Offline, move or edit cards while offline, then Reconnect & Sync.",
      status: "doing",
      priority: "urgent",
      assignee: "carol",
      order: 3,
    },
  },
  {
    id: "card-4",
    card: {
      title: "Test multi-tab real-time deltas",
      description: "Open two browser tabs side by side to watch WebSocket deltas sync instantly.",
      status: "doing",
      priority: "high",
      assignee: "alice",
      order: 4,
    },
  },
  {
    id: "card-5",
    card: {
      title: "Filter board by Priority or Assignee",
      description: "Each filter re-subscribes a live indexed .where().orderBy().watch() query.",
      status: "todo",
      priority: "medium",
      assignee: "dave",
      order: 5,
    },
  },
  {
    id: "card-6",
    card: {
      title: "Inspect query plans in Hemefox Studio",
      description: "Open /studio to browse /boards/main/cards, indexes, and live metrics.",
      status: "todo",
      priority: "low",
      assignee: "bob",
      order: 6,
    },
  },
];

export function cardsCollection(
  db: Pick<HemefoxClient, "collection">,
  collectionPath = CARDS_COLLECTION,
): ZdbCollectionRef<KanbanCard> {
  return db.collection<KanbanCard>(collectionPath);
}

/**
 * Idempotently provisions all Kanban board indexes via Hemefox's native WebSocket AdminIndex RPC.
 */
export async function ensureKanbanIndexes(client: HemefoxClient): Promise<IndexDef[]> {
  let latest: IndexDef[] = [];
  for (const def of KANBAN_INDEXES) {
    latest = await client.ensureIndex(def);
  }
  return latest;
}

/**
 * Runs a query/explain operation and transparently creates any missing index if Hemefox
 * responds with ErrorCode.INDEX_REQUIRED + err.suggestedIndex, then retries once.
 */
export async function withAutoIndex<T>(
  client: HemefoxClient,
  op: () => Promise<T>,
  onIndexCreated?: (name: string) => void,
): Promise<T> {
  try {
    return await op();
  } catch (err) {
    if (err instanceof ZdbError && err.code === ErrorCode.INDEX_REQUIRED && err.suggestedIndex) {
      await client.ensureIndex(err.suggestedIndex);
      onIndexCreated?.(err.suggestedIndex.name);
      return await op();
    }
    throw err;
  }
}

/**
 * Seeds initial Kanban cards via the typed Hemefox collection API if the board is empty.
 */
export async function seedKanbanBoard(client: HemefoxClient): Promise<number> {
  const existing = await cardsCollection(client).limit(1).get();
  if (existing.length > 0) return 0;

  const cards = cardsCollection(client);
  const now = Date.now();
  for (const seed of SEED_CARDS) {
    await cards.doc(seed.id).set({
      ...seed.card,
      updatedAt: now,
    });
  }
  return SEED_CARDS.length;
}

export function getCardIdFromPath(recordPath: string): string {
  const idx = recordPath.lastIndexOf("/");
  return idx === -1 ? recordPath : recordPath.slice(idx + 1);
}

export function formatPlanKind(planKind: number): string {
  switch (planKind) {
    case 0:
      return "primary_scan";
    case 1:
      return "index_scan";
    case 2:
      return "multi_range_index_scan";
    case 3:
      return "array_index_scan";
    case 4:
      return "short_circuit_denied";
    case 5:
      return "fulltext_index_scan";
    default:
      return `plan_${planKind}`;
  }
}
