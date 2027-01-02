import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { port, processServer, runId } from "./comparison.mjs";

export async function postgres(opts, dir, defer) {
  const { Client } = await import("pg");
  const settings = { connectionTimeoutMillis: 2000, application_name: "hemefox-comparison" };
  if (opts.pg) settings.connectionString = opts.pg;
  else {
    const data = join(dir, "pg");
    const password = runId();
    const n = await port();
    Object.assign(settings, { port: n, host: "127.0.0.1", database: "postgres", user: "bench", password });
    const init = join(dir, "init");
    writeFileSync(init, password + "\n", { mode: 0o600, flag: "wx" });
    try {
      execFileSync("initdb", ["-D", data, "--locale=C", "--encoding=UTF8", "-U", settings.user,
        "--auth-host=scram-sha-256", "--auth-local=trust", "--pwfile=" + init], { cwd: dir });
    } finally { unlinkSync(init); }
    const method = process.platform === "darwin" ? "fsync_writethrough" : "fdatasync";
    await processServer("postgres", ["-D", data, "-p", String(n), "-h", settings.host, "-k", "",
      "-c", "fsync=on", "-c", "synchronous_commit=on", "-c", "wal_sync_method=" + method], dir, defer, async () => {
      const c = new Client(settings);
      try { await c.connect(); return true; }
      finally { await c.end(); }
    }, "SIGINT");
  }
  const open = async () => {
    const client = new Client(settings);
    try {
      await client.connect();
      await client.query("SET synchronous_commit = on");
      return client;
    } catch (e) { await client.end(); throw e; }
  };
  const setup = await open();
  defer(() => setup.end());
  const show = async s => (await setup.query("SHOW " + s)).rows[0][s];
  assert.equal(await show("fsync"), "on");
  assert.equal(await show("synchronous_commit"), "on");
  const method = await show("wal_sync_method");
  const table = "bench_" + runId();
  const channel = "notify_" + runId();
  await setup.query(`CREATE TABLE ${table} (id TEXT PRIMARY KEY, status TEXT, score INTEGER, doc JSONB)`);
  defer(() => setup.query(`DROP TABLE ${table}`));
  await setup.query(`CREATE INDEX ${table}_status ON ${table} (status, score DESC)`);
  const get = `SELECT doc FROM ${table} WHERE id=$1`;
  const range = `SELECT doc FROM ${table} WHERE status='open' AND score BETWEEN $1 AND $2 ORDER BY score DESC LIMIT 20`;
  const insert = `INSERT INTO ${table} (id, status, score, doc) VALUES `;
  const upsert = insert + `($1, $2, $3, $4) ON CONFLICT (id) DO UPDATE
    SET status=EXCLUDED.status, score=EXCLUDED.score, doc=EXCLUDED.doc`;
  const publish = `WITH changed AS (${upsert} RETURNING doc) SELECT pg_notify('${channel}', doc::text) FROM changed`;
  const fields = d => [d.doc_id, d.status, d.score, JSON.stringify(d)];
  return {
    info: { engine: "pg", label: "PostgreSQL", version: await show("server_version"), driver: "pg",
      transport: opts.pg ? "external" : "loopback TCP",
      durability: "fsync=on, synchronous_commit=on, wal_sync_method=" + method },
    realtime: true,
    async seed(f) {
      await setup.query("BEGIN");
      try {
        for (let first = 0; first < f.records; first += 500) {
          const values = [], groups = [];
          for (let i = first; i < Math.min(first + 500, f.records); i++) {
            const p = values.length;
            groups.push(`($${p+1}, $${p+2}, $${p+3}, $${p+4})`);
            values.push(...fields(f.row(i)));
          }
          await setup.query(insert + groups.join(","), values);
        }
        await setup.query("COMMIT");
      } catch (e) { await setup.query("ROLLBACK"); throw e; }
      await setup.query(`ANALYZE ${table}`);
    },
    async connect() {
      const c = await open();
      const query = (name, text, values) => c.query({ name, text, values });
      return {
        close: () => c.end(),
        async plan(hi) {
          const plan = await c.query("EXPLAIN " + range, [0, hi]);
          assert(plan.rows.some(r => r["QUERY PLAN"].includes(table + "_status")), "PostgreSQL did not select the composite index");
          return "B-tree (status, score DESC)";
        },
        async get(id) { return (await query("point", get, [id])).rows[0]?.doc; },
        async range(lo, hi) { return (await query("range", range, [lo, hi])).rows.map(r => r.doc); },
        async put(d) {
          const r = d.seq >= 0 ? await query("publish", publish, fields(d)) : await query("put", upsert, fields(d));
          assert.equal(r.rowCount, 1);
        },
        async watch(deliver) {
          c.on("notification", ev => { if (ev.channel === channel) deliver(JSON.parse(ev.payload)); });
          await c.query("LISTEN " + channel);
          return () => c.query("UNLISTEN " + channel);
        },
      };
    },
  };
}
