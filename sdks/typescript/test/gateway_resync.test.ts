import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { SubscribeResyncReason } from "../src/types.ts";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const runner = resolve(root, "bench/compare/run_gateway_load.mjs");

test("a core overflow retires the gateway watch before its replacement", async () => {
  const { stdout } = await promisify(execFile)(process.execPath, [runner, "--check-resync"], {
    cwd: root,
    timeout: 30_000,
    env: {
      ...process.env,
      HEMEFOX_SERVER_BIN: resolve(process.env.HEMEFOX_SERVER_BIN ?? resolve(root, "build/bin/hemefox")),
    },
  });
  assert.deepEqual(JSON.parse(stdout), {
    resync: SubscribeResyncReason.BACKPRESSURE,
    terminal_events: 1,
    replacement_value: "after",
    stale_policy_resync: ["gateway", "direct"],
    security_version_delta: 1,
    invalid_boundary_status: 400,
  });
});
