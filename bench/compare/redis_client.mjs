import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { port, processServer, runId } from "./comparison.mjs";

async function execute(tx) {
  const result = await tx.exec();
  assert(result?.length);
  for (const [err] of result) if (err) throw err;
  return result;
}

export async function redis(opts, dir, defer) {
  const { Redis } = await import("ioredis");
  const settings = { lazyConnect: true, retryStrategy: () => null, connectTimeout: 2000,
    enableOfflineQueue: false, maxRetriesPerRequest: 0 };
  const open = async () => {
    const client = opts.redis ? new Redis(opts.redis, settings) : new Redis(settings);
    client.on("error", () => {}); // Connection errors are also delivered to the pending command.
    try { await client.connect(); return client; }
    catch (e) { client.disconnect(); throw e; }
  };
  if (!opts.redis) {
    Object.assign(settings, { host: "127.0.0.1", port: await port(), password: runId() });
    const path = join(dir, "redis.conf");
    writeFileSync(path, [
      "bind 127.0.0.1", "port " + settings.port, "requirepass " + settings.password,
      "appendonly yes", "appendfsync always", "no-appendfsync-on-rewrite no",
      "auto-aof-rewrite-percentage 0", 'save ""', "",
    ].join("\n"), { mode: 0o600, flag: "wx" });
    await processServer("redis-server", [path], dir, defer, async () => {
      const c = await open();
      try { return await c.ping() === "PONG"; } finally { await c.quit(); }
    });
  }
  const setup = await open();
  defer(() => setup.quit());
  const config = async key => (await setup.config("GET", key))[1];
  assert.equal(await config("appendonly"), "yes");
  assert.equal(await config("appendfsync"), "always");
  assert.equal(await config("no-appendfsync-on-rewrite"), "no");
  const version = (await setup.info("server")).match(/^redis_version:(\S+)/m)[1];
  const prefix = "bench:" + runId() + ":";
  const index = status => prefix + "idx:" + status;
  const channel = prefix + "updates";
  const owned = new Set();
  if (opts.redis) defer(async () => {
    const keys = [...owned];
    for (let i = 0; i < keys.length; i += 500) await setup.del(...keys.slice(i, i + 500));
  });
  // All fixture keys are inserts. The one updated key, hot, stays in
  // the open set. ZADD updates its score in the same transaction.
  function put(tx, d) {
    const key = prefix + d.doc_id, secondary = index(d.status), body = JSON.stringify(d);
    if (opts.redis) { owned.add(key); owned.add(secondary); }
    tx.set(key, body).zadd(secondary, d.score, key);
    if (d.seq >= 0) tx.publish(channel, body);
    return tx;
  }
  return {
    info: { engine: "redis", label: "Redis", version, driver: "ioredis",
      durability: "AOF, appendfsync always", index: "sorted set per status, ZREVRANGEBYSCORE + MGET",
      transport: opts.redis ? "external" : "loopback TCP" },
    realtime: true,
    async seed(f) {
      for (let first = 0; first < f.records; first += 500) {
        const batch = setup.multi();
        for (let i = first; i < Math.min(first + 500, f.records); i++) put(batch, f.row(i));
        await execute(batch);
      }
    },
    async connect() {
      const c = await open();
      return {
        close: () => c.quit(),
        async get(id) { return JSON.parse(await c.get(prefix + id)); },
        async put(d) { await execute(put(c.multi(), d)); },
        async range(lo, hi) {
          const ids = await c.zrevrangebyscore(index("open"), hi, lo, "LIMIT", 0, 20);
          return (await c.mget(...ids)).map(s => JSON.parse(s));
        },
        async watch(deliver) {
          c.on("message", (key, body) => { if (key === channel) deliver(JSON.parse(body)); });
          await c.subscribe(channel);
          return () => c.unsubscribe(channel);
        },
      };
    },
  };
}
