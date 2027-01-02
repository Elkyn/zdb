import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const root = fileURLToPath(new URL("../../", import.meta.url));
const read = path => readFileSync(join(root, path), "utf8");
const run = promisify(execFile);
const decode = text => text.replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&amp;", "&");
const sample = new Map(Array.from(read("docs/docs.html").matchAll(
  /<div class="code-head"><span>([^<]+)<\/span>.*?<\/div>\s*<pre><code>([\s\S]*?)<\/code><\/pre>/g
), ([, label, body]) => [label, decode(body)]));

async function freePort() {
  const listener = createServer().listen(0, "127.0.0.1");
  await once(listener, "listening");
  const { port } = listener.address();
  await new Promise(resolve => listener.close(resolve));
  return port;
}

test("the published guide works with a fresh local Hemefox server", async () => {
  const quickstart = sample.get("Terminal 2");
  assert(read("README.md").includes(quickstart));
  const script = quickstart.split("\n").slice(1, -1).join("\n");
  const address = "127.0.0.1:" + await freePort();
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(HEMEFOX_|ZDB_)/.test(k)));
  env.HEMEFOX_URL = "http://" + address;
  const bin = process.env.HEMEFOX_SERVER_BIN || join(root, "build/bin/hemefox");
  mkdirSync(join(root, "build"), { recursive: true });
  const dir = mkdtempSync(join(root, "build", "guide-"));
  const child = spawn(bin, ["--dev", "--listen=" + address, "--data-dir=" + dir], { env, stdio: "ignore" });
  const stopped = once(child, "exit");
  try {
    await once(child, "spawn");
    for (let n = 0; n < 100; n++) {
      assert.equal(child.exitCode, null);
      if (await fetch(env.HEMEFOX_URL + "/readyz").then(r => r.ok).catch(() => false)) break;
      assert(n < 99, "server readiness timeout");
      await delay(50);
    }
    const client = async body => {
      const { stdout } = await run(process.execPath, ["--input-type=module", "-e",
        body.replaceAll("127.0.0.1:7654", address)], { cwd: root, timeout: 15000, env });
      return stdout.trim();
    };
    assert.equal(await client(script), "/projects/atlas/tasks/t1 Review design");
    for (const key of ["Terminal", "Create search indexes", "Inspect the server"]) {
      for (const line of sample.get(key).replaceAll("\\\n", " ").split("\n")) {
        const [node, cli, ...args] = line.split(/\s+/);
        assert.deepEqual([node, cli], ["node", "cli/hemefoxctl.mjs"]);
        await run(process.execPath, [cli, ...args], { cwd: root, env, timeout: 15000 });
      }
    }
    const blocks = ["Edit one task", "Next page", "Use the composite index", "Hybrid search",
      "Count tasks by state", "Watch and release"].map(key => {
      assert(sample.has(key), key);
      return sample.get(key);
    });
    const extra = [
      ...blocks,
      'if (ranked.data[0]?.path !== "/articles/a1" || ranked.scores.length !== 1) throw Error("search results")',
      'if (byState.groups[0]?.values.tasks !== 1) throw Error("group count")',
    ].join("\n");
    assert.match(await client(script.replace("} finally {", extra + "\n} finally {")), /Review design/);
  } finally {
    child.kill("SIGTERM");
    const timer = setTimeout(() => child.kill("SIGKILL"), 3000);
    try { await stopped; } finally {
      clearTimeout(timer);
      rmSync(dir, { recursive: true, force: true });
    }
  }
});
