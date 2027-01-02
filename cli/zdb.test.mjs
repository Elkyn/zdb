import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.join(__dirname, "hemefoxctl.mjs");
const REPO_ROOT = path.resolve(__dirname, "..");
const RLS_EXAMPLE_PATH = path.join(REPO_ROOT, "docs", "snippets", "rls_example.json");
const DEFAULT_DEV_SECRET = "hemefox-local-dev-jwt-secret-change-in-prod-32b";

function runCli(args, envOverrides = {}) {
  const env = { ...process.env, ...envOverrides };
  // Ensure ambient HEMEFOX_JWT_* vars don't leak into default tests unless explicitly provided
  for (const k of ["HEMEFOX_JWT_ISSUER", "HEMEFOX_JWT_AUDIENCE", "HEMEFOX_JWT_HS256_SECRET", "HEMEFOX_TOKEN", "HEMEFOX_URL"]) {
    if (!(k in envOverrides)) delete env[k];
  }
  return execFileAsync(process.execPath, [CLI_PATH, ...args], { env });
}

function verifyHs256Jwt(token, secret) {
  const parts = token.trim().split(".");
  assert.equal(parts.length, 3, `Expected 3 JWT segments, got ${parts.length}`);
  const [encHeader, encPayload, signature] = parts;
  const expectedSig = crypto
    .createHmac("sha256", secret)
    .update(`${encHeader}.${encPayload}`)
    .digest("base64url");
  assert.equal(signature, expectedSig, "JWT HS256 signature mismatch");
  const header = JSON.parse(Buffer.from(encHeader, "base64url").toString("utf8"));
  const payload = JSON.parse(Buffer.from(encPayload, "base64url").toString("utf8"));
  return { header, payload };
}

test("--help exits 0 and lists dev-token and plan", async () => {
  const { stdout, stderr } = await runCli(["--help"]);
  assert.equal(stderr, "");
  assert.match(stdout, /\bdev-token\b/);
  assert.match(stdout, /\bplan\b/);
  assert.match(stdout, /'\/orgs\/\$orgId\/posts'/);
  assert.match(stdout, /hemefoxctl restore/);
  assert.match(stdout, /--signing-key-file/);
});

test("unknown subcommand exits 1 with stderr message", async () => {
  await assert.rejects(
    () => runCli(["bogus"]),
    (err) => {
      assert.equal(err.code, 1);
      assert.match(err.stderr, /Unknown command: bogus/);
      return true;
    },
  );
});

test("dev-token generates a valid default RFC 7519 HS256 JWT", async () => {
  const before = Math.floor(Date.now() / 1000);
  const { stdout, stderr } = await runCli(["dev-token"]);
  const after = Math.floor(Date.now() / 1000);
  assert.equal(stderr, "");

  const token = stdout.trim();
  const { header, payload } = verifyHs256Jwt(token, DEFAULT_DEV_SECRET);
  assert.deepEqual(header, { alg: "HS256", typ: "JWT" });
  assert.equal(payload.sub, "alice");
  assert.equal(payload.role, "admin");
  assert.equal(payload.iss, "https://auth.hemefox.local/");
  assert.equal(payload.aud, "hemefox-api");
  assert.equal(payload.admin, undefined);
  assert.ok(payload.iat >= before && payload.iat <= after, "iat should be within current second");
  assert.equal(payload.exp - payload.iat, 3600);
});

test("dev-token supports --sub, --role, --admin, --iss, --aud, --ttl, --secret, --claims, and --json", async () => {
  const customSecret = "unit-test-hs256-secret-at-least-32-bytes!";
  const { stdout, stderr } = await runCli([
    "dev-token",
    "--sub",
    "bob",
    "--role",
    "editor",
    "--admin",
    "--iss",
    "https://issuer.example/",
    "--aud",
    "custom-aud",
    "--ttl",
    "120",
    "--secret",
    customSecret,
    "--claims",
    '{"org_id":"acme","tier":"pro"}',
    "--json",
  ]);
  assert.equal(stderr, "");

  const parsed = JSON.parse(stdout);
  assert.equal(typeof parsed.token, "string");
  const verified = verifyHs256Jwt(parsed.token, customSecret);
  assert.deepEqual(parsed.header, verified.header);
  assert.deepEqual(parsed.payload, verified.payload);

  assert.equal(parsed.header.alg, "HS256");
  assert.equal(parsed.header.typ, "JWT");
  assert.equal(parsed.payload.sub, "bob");
  assert.equal(parsed.payload.role, "editor");
  assert.equal(parsed.payload.admin, true);
  assert.equal(parsed.payload.iss, "https://issuer.example/");
  assert.equal(parsed.payload.aud, "custom-aud");
  assert.equal(parsed.payload.exp - parsed.payload.iat, 120);
  assert.equal(parsed.payload.org_id, "acme");
  assert.equal(parsed.payload.tier, "pro");
});

test("plan distinguishes unchanged vs create/update boundaries and indexes without mutations", async () => {
  const recordedRequests = [];
  let mockSchemaResponse = {
    security_version: 7,
    dev_mode: true,
    boundaries: [
      {
        pattern: "/orgs/$orgId/posts/$postId",
        partition_source: "orgId",
        partition_is_literal: false,
        bucket_count: 1,
      },
    ],
    indexes: [],
    collections: [],
    schemas: [],
  };

  const server = http.createServer((req, res) => {
    recordedRequests.push({ method: req.method, url: req.url });
    if (req.method === "GET" && req.url === "/admin/schema") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(mockSchemaResponse));
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "not_found" }));
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Human-readable plan output: boundary is unchanged, index needs create
    const textRes = await runCli(["plan", "-f", RLS_EXAMPLE_PATH, "--url", baseUrl]);
    assert.match(textRes.stdout, /= unchanged\s+\/orgs\/\$orgId\/posts\/\$postId/);
    assert.match(textRes.stdout, /\+ create\s+#201 posts_status_score/);
    assert.match(textRes.stdout, /~ upsert\s+\/orgs\/\$orgId\/posts\/\$postId/);
    assert.match(textRes.stdout, /~ upsert\s+acme\/alice/);

    // 2. JSON plan output for CI checks
    const jsonRes = await runCli(["plan", "-f", RLS_EXAMPLE_PATH, "--url", baseUrl, "--json"]);
    const plan = JSON.parse(jsonRes.stdout);
    assert.equal(plan.security_version, 7);
    assert.equal(plan.boundaries.length, 1);
    assert.equal(plan.boundaries[0].action, "unchanged");
    assert.equal(plan.indexes.length, 1);
    assert.equal(plan.indexes[0].action, "create");
    assert.equal(plan.indexes[0].name, "posts_status_score");
    assert.equal(plan.rls.length, 1);
    assert.equal(plan.rls[0].action, "upsert");
    assert.equal(plan.memberships.length, 1);
    assert.equal(plan.memberships[0].action, "upsert");
    assert.deepEqual(plan.summary, {
      create: 1,
      update: 0,
      unchanged: 1,
      upsert: 2,
      has_changes: true,
    });

    // 3. Drift case: boundary partition changed (~ update), index already ready (= unchanged)
    mockSchemaResponse = {
      security_version: 8,
      boundaries: [
        {
          pattern: "/orgs/$orgId/posts/$postId",
          partition_source: "legacyOrg",
          partition_is_literal: false,
        },
      ],
      indexes: [
        {
          id: 201,
          name: "posts_status_score",
          collection_pattern: "/orgs/$orgId/posts",
          kind: "composite",
          state: "ready",
          fields: [
            { name: "status", direction: "asc" },
            { name: "score", direction: "desc" },
          ],
        },
      ],
    };

    const driftRes = await runCli(["plan", "-f", RLS_EXAMPLE_PATH, "--url", baseUrl, "--json"]);
    const driftPlan = JSON.parse(driftRes.stdout);
    assert.equal(driftPlan.boundaries[0].action, "update");
    assert.ok(driftPlan.boundaries[0].changes.some((c) => c.includes("partition_source")));
    assert.equal(driftPlan.indexes[0].action, "unchanged");
    assert.equal(driftPlan.summary.create, 0);
    assert.equal(driftPlan.summary.update, 1);
    assert.equal(driftPlan.summary.unchanged, 1);

    // Confirm strictly read-only: only GET /admin/schema requests were made
    assert.ok(recordedRequests.length >= 3);
    assert.ok(
      recordedRequests.every((r) => r.method === "GET" && r.url === "/admin/schema"),
      `Expected zero mutations, recorded: ${JSON.stringify(recordedRequests)}`,
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("index create --kind vector sends POST /admin/index with vector parameters and supports --wait", async () => {
  const recorded = [];
  let schemaPolls = 0;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const parsedBody = rawBody ? JSON.parse(rawBody) : null;
      recorded.push({ method: req.method, url: req.url, body: parsedBody });

      if (req.method === "POST" && req.url === "/admin/index") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            id: 42,
            created: true,
            indexes: [
              {
                id: 42,
                name: parsedBody.name,
                collection_pattern: parsedBody.collection_pattern,
                kind: "vector",
                state: "building",
                fields: parsedBody.fields,
                dimensions: parsedBody.dimensions,
                metric: parsedBody.metric,
                m: parsedBody.m,
                ef_construction: parsedBody.ef_construction,
              },
            ],
          }),
        );
        return;
      }

      if (req.method === "GET" && req.url === "/admin/schema") {
        schemaPolls += 1;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            indexes: [
              {
                id: 42,
                name: "docs_embedding_cos",
                collection_pattern: "/orgs/$orgId/docs/$id",
                kind: "vector",
                state: "ready",
                fields: [{ name: "embedding", direction: "asc" }],
                dimensions: 384,
                metric: "cosine",
                m: 24,
                ef_construction: 128,
              },
            ],
          }),
        );
        return;
      }

      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "not_found" }));
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const { stdout, stderr } = await runCli([
      "index",
      "create",
      "/orgs/$orgId/docs/$id",
      "embedding",
      "--kind",
      "vector",
      "--dims",
      "384",
      "--metric",
      "cosine",
      "--m",
      "24",
      "--ef-construction",
      "128",
      "--name",
      "docs_embedding_cos",
      "--wait",
      "--url",
      baseUrl,
    ]);
    assert.equal(stderr, "");
    assert.match(stdout, /Created index #42 "docs_embedding_cos" \(vector dims=384 metric=cosine, ready\)/);
    assert.equal(schemaPolls, 1);
    assert.equal(recorded[0].method, "POST");
    assert.equal(recorded[0].url, "/admin/index");
    assert.deepEqual(recorded[0].body, {
      action: "create",
      name: "docs_embedding_cos",
      collection_pattern: "/orgs/$orgId/docs/$id",
      kind: "vector",
      state: "building",
      fields: [{ name: "embedding", direction: "asc" }],
      dimensions: 384,
      metric: "cosine",
      m: 24,
      ef_construction: 128,
    });

    // Validation: missing --dims fails fast
    await assert.rejects(
      () => runCli(["index", "create", "/orgs/$orgId/docs/$id", "embedding", "--kind", "vector", "--url", baseUrl]),
      (err) => {
        assert.equal(err.code, 1);
        assert.match(err.stderr, /requires --dims/);
        return true;
      },
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("query supports --vector-field, --vector, --metric, --ef-search, and --max-distance", async () => {
  const recorded = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const parsedBody = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      recorded.push({ method: req.method, url: req.url, body: parsedBody });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          items: [{ path: "/orgs/acme/docs/d1", distance: 0.12, value: { title: "Guide" } }],
        }),
      );
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const { stdout, stderr } = await runCli([
      "query",
      "/orgs/acme/docs",
      "--vector-field",
      "embedding",
      "--vector",
      "[0.1, -0.2, 0.3]",
      "--metric",
      "cosine",
      "--ef-search",
      "64",
      "--max-distance",
      "0.4",
      "--limit",
      "10",
      "--url",
      baseUrl,
    ]);
    assert.equal(stderr, "");
    const out = JSON.parse(stdout);
    assert.equal(out.items[0].distance, 0.12);
    assert.equal(recorded.length, 1);
    assert.deepEqual(recorded[0], {
      method: "POST",
      url: "/admin/query",
      body: {
        collection: "/orgs/acme/docs",
        limit: 10,
        vector: {
          field: "embedding",
          values: [0.1, -0.2, 0.3],
          metric: "cosine",
          ef_search: 64,
          max_distance: 0.4,
        },
      },
    });

    // Validation: negative max-distance allowed (for dot metric), invalid JSON rejected
    await assert.rejects(
      () =>
        runCli([
          "query",
          "/orgs/acme/docs",
          "--vector-field",
          "embedding",
          "--vector",
          "not-json",
          "--url",
          baseUrl,
        ]),
      (err) => {
        assert.equal(err.code, 1);
        assert.match(err.stderr, /Invalid --vector JSON array/);
        return true;
      },
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("index create --kind geo and --collection-group send POST /admin/index and index list displays metadata", async () => {
  const recorded = [];
  const createdIndexes = [];

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const parsedBody = rawBody ? JSON.parse(rawBody) : null;
      recorded.push({ method: req.method, url: req.url, body: parsedBody });

      if (req.method === "POST" && req.url === "/admin/index") {
        const id = 50 + createdIndexes.length;
        const entry = {
          id,
          name: parsedBody.name,
          collection_pattern: parsedBody.collection_pattern,
          kind: parsedBody.kind,
          state: "ready",
          fields: parsedBody.fields || [],
          ...(parsedBody.kind === "geo"
            ? {
                geo_curve: "hilbert64",
                geo_min_level: parsedBody.geo_min_level ?? 4,
                geo_max_level: parsedBody.geo_max_level ?? 20,
              }
            : {}),
          ...(parsedBody.collection_group ? { collection_group: true } : {}),
        };
        createdIndexes.push(entry);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, id, created: true, indexes: createdIndexes }));
        return;
      }

      if (req.method === "GET" && req.url === "/admin/schema") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ indexes: createdIndexes }));
        return;
      }

      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "not_found" }));
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Geo index with custom min/max levels and collection_group
    const geoRes = await runCli([
      "index",
      "create",
      "**/places/$id",
      "category",
      "loc",
      "--kind",
      "geo",
      "--geo-min-level",
      "6",
      "--geo-max-level",
      "18",
      "--collection-group",
      "--name",
      "cg_places_loc",
      "--sync",
      "--url",
      baseUrl,
    ]);
    assert.equal(geoRes.stderr, "");
    assert.match(geoRes.stdout, /Created index #50 "cg_places_loc" \(geo levels=6\.\.18 collection_group, ready\)/);
    assert.deepEqual(recorded[0].body, {
      action: "create",
      name: "cg_places_loc",
      collection_pattern: "**/places/$id",
      kind: "geo",
      state: "ready",
      fields: [
        { name: "category", direction: "asc" },
        { name: "loc", direction: "asc" },
      ],
      geo_min_level: 6,
      geo_max_level: 18,
      collection_group: true,
    });

    // 2. Collection-group scalar index with 0 fields allowed
    const cgRes = await runCli([
      "index",
      "create",
      "**/comments/$id",
      "--collection-group",
      "--name",
      "cg_comments_all",
      "--url",
      baseUrl,
    ]);
    assert.equal(cgRes.stderr, "");
    assert.deepEqual(recorded[1].body, {
      action: "create",
      name: "cg_comments_all",
      collection_pattern: "**/comments/$id",
      kind: "scalar",
      state: "building",
      fields: [],
      collection_group: true,
    });

    // 3. index list displays geo levels and collection_group scope
    const listRes = await runCli(["index", "list", "--url", baseUrl]);
    assert.equal(listRes.stderr, "");
    assert.match(listRes.stdout, /geo\(6\.\.18\)/);
    assert.match(listRes.stdout, /collection_group/);
    assert.match(listRes.stdout, /cg_places_loc/);
    assert.match(listRes.stdout, /cg_comments_all/);

    // 4. Validation: geo_min_level > geo_max_level rejected
    await assert.rejects(
      () =>
        runCli([
          "index",
          "create",
          "/orgs/$orgId/places/$id",
          "loc",
          "--kind",
          "geo",
          "--geo-min-level",
          "22",
          "--geo-max-level",
          "10",
          "--url",
          baseUrl,
        ]),
      (err) => {
        assert.equal(err.code, 1);
        assert.match(err.stderr, /must be <= --geo-max-level/);
        return true;
      },
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("query supports DX filter operators (--where startsWith, array-contains-any, not-in, exists)", async () => {
  const recorded = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      recorded.push(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ items: [] }));
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const { stderr } = await runCli([
      "query",
      "/orgs/acme/users",
      "--where",
      "code startsWith 007",
      "--where",
      "tags array-contains-any zig,rust",
      "--where",
      'status not-in ["deleted","banned"]',
      "--where",
      "email exists true",
      "--where",
      "deleted_at exists false",
      "--url",
      baseUrl,
    ]);
    assert.equal(stderr, "");
    assert.deepEqual(recorded[0], {
      limit: 50,
      collection: "/orgs/acme/users",
      filters: [
        { field: "code", op: "startsWith", value: "007" },
        { field: "tags", op: "array-contains-any", value: ["zig", "rust"] },
        { field: "status", op: "not-in", value: ["deleted", "banned"] },
        { field: "email", op: "exists", value: true },
        { field: "deleted_at", op: "exists", value: false },
      ],
    });

    await assert.rejects(
      () => runCli(["query", "/orgs/acme/users", "--where", "email exists maybe", "--url", baseUrl]),
      (err) => {
        assert.equal(err.code, 1);
        assert.match(err.stderr, /Invalid boolean value/);
        return true;
      },
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("query supports aggregations, hybrid RRF, geo, and collection-group modes", async () => {
  const recorded = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      recorded.push(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ items: [], groups: [{ key: { status: "paid" }, values: { total: 420 } }] }));
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Server-side Aggregations
    await runCli([
      "query",
      "/orgs/acme/orders",
      "--group-by",
      "status,region",
      "--count",
      "cnt",
      "--sum",
      "total:amount",
      "--avg",
      "avg_amt:amount",
      "--min",
      "min_amt:amount",
      "--max",
      "max_amt:amount",
      "--group-order-by",
      "total:desc",
      "--group-limit",
      "20",
      "--url",
      baseUrl,
    ]);
    assert.deepEqual(recorded[0], {
      limit: 50,
      collection: "/orgs/acme/orders",
      aggregations: [
        { alias: "cnt", op: "count" },
        { alias: "total", op: "sum", field: "amount" },
        { alias: "avg_amt", op: "avg", field: "amount" },
        { alias: "min_amt", op: "min", field: "amount" },
        { alias: "max_amt", op: "max", field: "amount" },
      ],
      group_by: ["status", "region"],
      group_order_by: [{ field: "total", direction: "desc" }],
      group_limit: 20,
    });

    // 2. Hybrid RRF
    await runCli([
      "query",
      "/orgs/acme/docs",
      "--fulltext",
      "zig consensus raft",
      "--fulltext-field",
      "body",
      "--match-mode",
      "any_term",
      "--vector-field",
      "embedding",
      "--vector",
      "[0.5, 0.5]",
      "--hybrid",
      "--rrf-k",
      "40",
      "--bm25-weight",
      "1.5",
      "--vector-weight",
      "0.8",
      "--fulltext-score",
      "--limit",
      "10",
      "--url",
      baseUrl,
    ]);
    assert.deepEqual(recorded[1], {
      limit: 10,
      collection: "/orgs/acme/docs",
      fulltext: { text: "zig consensus raft", field: "body", match_mode: "any_term" },
      vector: { field: "embedding", values: [0.5, 0.5] },
      hybrid: { rrf_k: 40, bm25_weight: 1.5, vector_weight: 0.8, bm25_only: false },
      fulltext_score: true,
    });

    // 3. BM25-only scoring
    await runCli([
      "query",
      "/orgs/acme/docs",
      "--fulltext",
      "distributed storage",
      "--bm25-only",
      "--url",
      baseUrl,
    ]);
    assert.deepEqual(recorded[2], {
      limit: 50,
      collection: "/orgs/acme/docs",
      fulltext: { text: "distributed storage" },
      hybrid: { rrf_k: 60, bm25_weight: 1.0, vector_weight: 0.0, bm25_only: true },
    });

    // 4. Geo near-geo & within-box
    await runCli([
      "query",
      "/orgs/acme/places",
      "--near-geo",
      "loc:48.8566,2.3522,5000",
      "--url",
      baseUrl,
    ]);
    assert.deepEqual(recorded[3], {
      limit: 50,
      collection: "/orgs/acme/places",
      geo: { field: "loc", near: { lat: 48.8566, lng: 2.3522, radius_meters: 5000 } },
    });

    await runCli([
      "query",
      "/orgs/acme/places",
      "--near-geo",
      "loc:48.8566,2.3522,0",
      "--url",
      baseUrl,
    ]);
    assert.deepEqual(recorded[4], {
      limit: 50,
      collection: "/orgs/acme/places",
      geo: { field: "loc", near: { lat: 48.8566, lng: 2.3522, radius_meters: 0 } },
    });

    await assert.rejects(
      () =>
        runCli([
          "query",
          "/orgs/acme/places",
          "--near-geo",
          "loc:48.8566,2.3522,-1",
          "--url",
          baseUrl,
        ]),
      (err) => {
        assert.equal(err.code, 1);
        assert.match(err.stderr, /Invalid --near-geo radius_m/);
        return true;
      },
    );

    await runCli([
      "query",
      "/orgs/acme/places",
      "--within-box",
      "loc:48.8,2.2,48.9,2.4",
      "--url",
      baseUrl,
    ]);
    assert.deepEqual(recorded[5], {
      limit: 50,
      collection: "/orgs/acme/places",
      geo: { field: "loc", within_box: { min_lat: 48.8, min_lng: 2.2, max_lat: 48.9, max_lng: 2.4 } },
    });

    // 5. Collection Group (shorthand without collection, and full object with scope/depths)
    await runCli(["query", "--collection-group", "comments", "--limit", "25", "--url", baseUrl]);
    assert.deepEqual(recorded[6], {
      limit: 25,
      collection_group: "comments",
    });

    await runCli([
      "query",
      "--collection-group",
      "comments",
      "--scope",
      "/orgs/acme",
      "--min-depth",
      "4",
      "--max-depth",
      "6",
      "--where",
      "author == alice",
      "--url",
      baseUrl,
    ]);
    assert.deepEqual(recorded[7], {
      limit: 50,
      filters: [{ field: "author", op: "==", value: "alice" }],
      collection_group: {
        collection_id: "comments",
        scope_prefix: "/orgs/acme",
        min_depth: 4,
        max_depth: 6,
      },
    });

    // 6. Validation errors
    await assert.rejects(
      () =>
        runCli([
          "query",
          "/orgs/acme/places",
          "--near-geo",
          "loc:48.8,2.3,1000",
          "--within-box",
          "loc:48,2,49,3",
          "--url",
          baseUrl,
        ]),
      (err) => {
        assert.equal(err.code, 1);
        assert.match(err.stderr, /Cannot pass both --near-geo and --within-box/);
        return true;
      },
    );

    await assert.rejects(
      () =>
        runCli([
          "query",
          "--collection-group",
          "comments",
          "--min-depth",
          "8",
          "--max-depth",
          "4",
          "--url",
          baseUrl,
        ]),
      (err) => {
        assert.equal(err.code, 1);
        assert.match(err.stderr, /must be <= --max-depth/);
        return true;
      },
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("dev-token picks up Hemefox issuer, audience and signing configuration", async () => {
  const env = {
    HEMEFOX_JWT_HS256_SECRET: "cli-unit-test-key-with-at-least-32-bytes",
    HEMEFOX_JWT_ISSUER: "https://issuer.example",
    HEMEFOX_JWT_AUDIENCE: "tasks",
  };
  const { stdout } = await runCli(["dev-token", "--role", "member"], env);
  const { payload } = verifyHs256Jwt(stdout, env.HEMEFOX_JWT_HS256_SECRET);
  assert.equal(payload.iss, env.HEMEFOX_JWT_ISSUER);
  assert.equal(payload.aud, env.HEMEFOX_JWT_AUDIENCE);
  assert.equal(payload.role, "member");
});
