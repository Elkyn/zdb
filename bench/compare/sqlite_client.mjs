import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";

function connection({ path, sync }) {
  const db = new DatabaseSync(path);
  db.exec(`PRAGMA busy_timeout=60000;
    PRAGMA journal_mode=WAL;
    PRAGMA synchronous=${sync};
    PRAGMA fullfsync=ON;
    PRAGMA cache_size=-32768;`);
  const setting = key => db.prepare("PRAGMA " + key).get()[key];
  assert.equal(setting("journal_mode"), "wal");
  assert.equal(setting("synchronous"), sync === "FULL" ? 2 : 1);
  assert.equal(setting("fullfsync"), 1);
  return db;
}

const insert = "INSERT INTO bench (id, status, score, doc) VALUES (?, ?, ?, ?)";
const range = "SELECT doc FROM bench WHERE status='open' AND score BETWEEN ? AND ? ORDER BY score DESC LIMIT 20";
const write = (stmt, d) => stmt.run(d.doc_id, d.status, d.score, JSON.stringify(d));

if (!isMainThread) {
  const db = connection(workerData);
  const get = db.prepare("SELECT doc FROM bench WHERE id=?");
  const put = db.prepare(insert);
  const list = db.prepare(range);
  parentPort.on("message", ([op, a, b]) => {
    switch (op) {
      case "get": parentPort.postMessage(JSON.parse(get.get(a).doc)); break;
      case "range": parentPort.postMessage(list.all(a, b).map(r => JSON.parse(r.doc))); break;
      case "put": parentPort.postMessage(write(put, a).changes); break;
      case "close": db.close(); parentPort.close(); break;
      default: throw new Error("Unknown SQLite operation");
    }
  });
  parentPort.postMessage("ready");
}

// Each client has a dedicated connection and thread. Message passing is
// inside the measurement. Each client waits for its reply before sending again.
async function connect(settings) {
  const worker = new Worker(new URL(import.meta.url), { workerData: settings, execArgv: [] });
  let resolve, reject, failure;
  function wait() {
    if (failure) return Promise.reject(failure);
    return new Promise((res, rej) => { resolve = res; reject = rej; });
  }
  worker.on("message", data => resolve(data));
  worker.on("error", e => { failure = e; reject(e); });
  const done = new Promise(ok => worker.once("exit", code => {
    failure ??= new Error("SQLite worker closed");
    reject(failure);
    ok(code);
  }));
  assert.equal(await wait(), "ready");
  const call = (...args) => { const p = wait(); worker.postMessage(args); return p; };
  return {
    get: id => call("get", id),
    range: (lo, hi) => call("range", lo, hi),
    async put(d) { assert.equal(await call("put", d), 1); },
    async close() { worker.postMessage(["close"]); assert.equal(await done, 0); },
  };
}

export function sqlite(path, sync, defer) {
  const settings = { path, sync };
  const db = connection(settings);
  defer(() => db.close());
  db.exec(`CREATE TABLE bench (id TEXT PRIMARY KEY, status TEXT, score INTEGER, doc TEXT);
    CREATE INDEX by_status_score ON bench (status, score DESC);`);
  const plan = db.prepare("EXPLAIN QUERY PLAN " + range).all(0, 500).map(r => r.detail).join(" ");
  assert.match(plan, /by_status_score/);
  const version = db.prepare("SELECT sqlite_version() AS v").get().v;
  return {
    info: { engine: "sqlite", label: "SQLite", version, driver: "node:sqlite", index: plan,
      durability: `WAL, synchronous=${sync}, fullfsync=ON`, transport: "worker per connection" },
    connect: () => connect(settings),
    seed(f) {
      const stmt = db.prepare(insert);
      db.exec("BEGIN");
      for (let i = 0; i < f.records; i++) write(stmt, f.row(i));
      db.exec("COMMIT");
    },
  };
}
