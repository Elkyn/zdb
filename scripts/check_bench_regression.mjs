#!/usr/bin/env node
/**
 * ZDB Performance Qualification & Regression Gate
 *
 * Parses structured JSON outputs from the embedded 12-workload benchmark suite and the
 * live-server E2E benchmark suite (accepting either raw `zdb-bench --json` output with
 * `=== [E2E ]JSON SUMMARY ===` markers or pure extracted JSON files), validates every
 * metric against `bench/baselines.json`, prints a Markdown PASS/FAIL qualification table,
 * and exits with code 1 on any threshold breach.
 */

import fs from "node:fs";
import path from "node:path";

function parseArgs(argv) {
  const args = {
    embedded: null,
    e2e: null,
    baselines: "bench/baselines.json",
    embeddedRssKb: null,
    e2eRssKb: null,
    markdownOut: null,
    platform: "auto",
    smoke: false,
  };

  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--embedded" && i + 1 < argv.length) {
      args.embedded = argv[++i];
    } else if (a.startsWith("--embedded=")) {
      args.embedded = a.slice("--embedded=".length);
    } else if (a === "--e2e" && i + 1 < argv.length) {
      args.e2e = argv[++i];
    } else if (a.startsWith("--e2e=")) {
      args.e2e = a.slice("--e2e=".length);
    } else if (a === "--baselines" && i + 1 < argv.length) {
      args.baselines = argv[++i];
    } else if (a.startsWith("--baselines=")) {
      args.baselines = a.slice("--baselines=".length);
    } else if (a === "--embedded-rss-kb" && i + 1 < argv.length) {
      args.embeddedRssKb = parseOptionalNumber(argv[++i]);
    } else if (a.startsWith("--embedded-rss-kb=")) {
      args.embeddedRssKb = parseOptionalNumber(a.slice("--embedded-rss-kb=".length));
    } else if (a === "--e2e-rss-kb" && i + 1 < argv.length) {
      args.e2eRssKb = parseOptionalNumber(argv[++i]);
    } else if (a.startsWith("--e2e-rss-kb=")) {
      args.e2eRssKb = parseOptionalNumber(a.slice("--e2e-rss-kb=".length));
    } else if (a === "--markdown-out" && i + 1 < argv.length) {
      args.markdownOut = argv[++i];
    } else if (a.startsWith("--markdown-out=")) {
      args.markdownOut = a.slice("--markdown-out=".length);
    } else if (a === "--platform" && i + 1 < argv.length) {
      args.platform = argv[++i];
    } else if (a.startsWith("--platform=")) {
      args.platform = a.slice("--platform=".length);
    } else if (a === "--smoke") {
      args.smoke = true;
    } else if (a === "--help" || a === "-h") {
      console.log(
        "Usage: node scripts/check_bench_regression.mjs --embedded <path> --e2e <path> " +
          "[--baselines bench/baselines.json] [--embedded-rss-kb <kb>] [--e2e-rss-kb <kb>] " +
          "[--markdown-out <path>] [--smoke]"
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  return args;
}

function parseOptionalNumber(raw) {
  if (raw === null || raw === undefined || raw === "" || raw === "n/a") return null;
  const n = Number(raw);
  return Number.isFinite(n) ? n : null;
}

function loadBenchJson(filePath, beginMarker, endMarker) {
  const text = fs.readFileSync(filePath, "utf8").trim();
  if (text.startsWith("{")) {
    return JSON.parse(text);
  }
  const startIdx = text.indexOf(beginMarker);
  if (startIdx === -1) {
    throw new Error(`Could not find '${beginMarker}' or raw JSON object in ${filePath}`);
  }
  const afterStart = startIdx + beginMarker.length;
  const endIdx = text.indexOf(endMarker, afterStart);
  const slice = (endIdx === -1 ? text.slice(afterStart) : text.slice(afterStart, endIdx)).trim();
  return JSON.parse(slice);
}

function extractNumberFromDetail(detail, regex) {
  if (typeof detail !== "string") return null;
  const m = detail.match(regex);
  if (!m) return null;
  const val = Number(m[1]);
  return Number.isFinite(val) ? val : null;
}

function fmtNum(n, digits = 2) {
  if (n === null || n === undefined || !Number.isFinite(n)) return "n/a";
  if (Number.isInteger(n)) return n.toLocaleString("en-US");
  return n.toLocaleString("en-US", {
    minimumFractionDigits: 0,
    maximumFractionDigits: digits,
  });
}

function main() {
  const args = parseArgs(process.argv);
  if (!args.embedded && !args.e2e) {
    console.error("ERROR: provide at least one of --embedded <path> or --e2e <path>");
    process.exit(1);
  }

  const rawBaselines = JSON.parse(fs.readFileSync(path.resolve(args.baselines), "utf8"));
  const activePlatform = args.platform === "auto" ? process.platform : args.platform;
  const baselines = applyPlatformOverrides(rawBaselines, activePlatform);
  const checks = [];

  function addCheck(suite, label, actualStr, thresholdStr, passed, note = "") {
    checks.push({ suite, label, actualStr, thresholdStr, passed, note });
  }

  // 1. Validate Embedded 12-Workload Suite
  if (args.embedded) {
    const emb = loadBenchJson(args.embedded, "=== JSON SUMMARY ===", "=== END JSON SUMMARY ===");
    const isSmoke = args.smoke || emb.mode === "smoke";
    const byId = new Map();
    for (const w of emb.workloads || []) {
      byId.set(String(w.id), w);
    }

    const rules = (baselines.embedded && baselines.embedded.workloads) || {};
    for (const [id, rule] of Object.entries(rules)) {
      const w = byId.get(id);
      const labelBase = `W${id} ${rule.name || (w ? w.name : "")}`.trim();
      if (!w) {
        addCheck("Embedded", labelBase, "MISSING", "present", false, "workload missing from JSON");
        continue;
      }

      if (rule.min_ops_per_sec !== undefined) {
        const ok = isSmoke ? true : w.ops_per_sec >= rule.min_ops_per_sec;
        addCheck(
          "Embedded",
          `${labelBase} throughput`,
          `${fmtNum(w.ops_per_sec, 1)} ops/s`,
          `>= ${fmtNum(rule.min_ops_per_sec, 0)} ops/s`,
          ok,
          isSmoke && w.ops_per_sec < rule.min_ops_per_sec ? "smoke mode" : ""
        );
      }

      if (rule.max_p99_us !== undefined) {
        const ok = isSmoke ? true : w.p99_us <= rule.max_p99_us;
        addCheck(
          "Embedded",
          `${labelBase} p99`,
          `${fmtNum(w.p99_us, 2)} us`,
          `<= ${fmtNum(rule.max_p99_us, 2)} us`,
          ok,
          isSmoke && w.p99_us > rule.max_p99_us ? "smoke mode" : ""
        );
      }

      if (rule.max_records_scanned_per_result !== undefined) {
        const scannedPerRes =
          extractNumberFromDetail(w.detail, /records_scanned_per_result=([0-9.]+)/) ??
          (emb.observability_metrics ? emb.observability_metrics.records_scanned_per_result : null);
        const ok = scannedPerRes !== null && scannedPerRes <= rule.max_records_scanned_per_result;
        addCheck(
          "Embedded",
          `${labelBase} scan/result`,
          scannedPerRes !== null ? fmtNum(scannedPerRes, 3) : "MISSING",
          `<= ${fmtNum(rule.max_records_scanned_per_result, 2)}`,
          ok
        );
      }

      if (rule.min_compact_steps !== undefined) {
        const steps =
          typeof w.compact_steps === "number"
            ? w.compact_steps
            : extractNumberFromDetail(w.detail, /compact_steps=(\d+)/);
        const ok = steps !== null && steps >= rule.min_compact_steps;
        addCheck(
          "Embedded",
          `${labelBase} compact_steps`,
          steps !== null ? String(steps) : "MISSING",
          `>= ${rule.min_compact_steps}`,
          ok
        );
      }

      if (rule.require_bytes_reclaimed) {
        let reclaimed =
          typeof w.reclaimed_bytes === "number"
            ? w.reclaimed_bytes
            : extractNumberFromDetail(w.detail, /reclaimed_bytes=(-?\d+)/);
        if (reclaimed === null) {
          const before =
            typeof w.storage_before_bytes === "number"
              ? w.storage_before_bytes
              : extractNumberFromDetail(w.detail, /storage_before_bytes=(\d+)/);
          const after =
            typeof w.storage_after_bytes === "number"
              ? w.storage_after_bytes
              : extractNumberFromDetail(w.detail, /storage_after_bytes=(\d+)/);
          if (before !== null && after !== null) reclaimed = before - after;
        }
        const ok = reclaimed !== null && reclaimed > 0;
        addCheck(
          "Embedded",
          `${labelBase} reclaimed_bytes`,
          reclaimed !== null ? `${fmtNum(reclaimed, 0)} B` : "MISSING",
          "> 0 B",
          ok
        );
      }

      if (rule.min_compactions !== undefined) {
        const compactions =
          typeof w.compactions === "number"
            ? w.compactions
            : extractNumberFromDetail(w.detail, /compactions=(\d+)/);
        const ok = compactions !== null && compactions >= rule.min_compactions;
        addCheck(
          "Embedded",
          `${labelBase} compactions`,
          compactions !== null ? String(compactions) : "MISSING",
          `>= ${rule.min_compactions}`,
          ok
        );
      }

      if (rule.max_p99_ratio !== undefined) {
        const ratio =
          typeof w.p99_ratio === "number"
            ? w.p99_ratio
            : extractNumberFromDetail(w.detail, /ratio=([0-9.]+)x/);
        const ok = ratio !== null && ratio <= rule.max_p99_ratio;
        addCheck(
          "Embedded",
          `${labelBase} p99 h2/h1 ratio`,
          ratio !== null ? `${fmtNum(ratio, 2)}x` : "MISSING",
          `<= ${fmtNum(rule.max_p99_ratio, 2)}x`,
          ok
        );
      }
    }
  }

  // 2. Validate Live-Server E2E Suite (E1-E8)
  if (args.e2e) {
    const e2e = loadBenchJson(args.e2e, "=== E2E JSON SUMMARY ===", "=== END E2E JSON SUMMARY ===");
    const isSmoke = args.smoke || e2e.mode === "smoke";
    const byId = new Map();
    for (const b of e2e.e2e_benchmarks || []) {
      byId.set(String(b.id), b);
    }

    const rules = (baselines.e2e && baselines.e2e.benchmarks) || {};
    for (const [id, rule] of Object.entries(rules)) {
      const b = byId.get(id);
      const labelBase = rule.name || `E${id}`;
      if (!b) {
        addCheck("E2E", labelBase, "MISSING", "present", false, "benchmark missing from JSON");
        continue;
      }

      if (rule.min_ops_per_sec !== undefined) {
        const ok = isSmoke ? true : b.ops_per_sec >= rule.min_ops_per_sec;
        addCheck(
          "E2E",
          `${labelBase} throughput`,
          `${fmtNum(b.ops_per_sec, 1)} ops/s`,
          `>= ${fmtNum(rule.min_ops_per_sec, 0)} ops/s`,
          ok,
          isSmoke && b.ops_per_sec < rule.min_ops_per_sec ? "smoke mode" : ""
        );
      }

      if (rule.max_p99_us !== undefined) {
        const ok = isSmoke ? true : b.p99_us <= rule.max_p99_us;
        addCheck(
          "E2E",
          `${labelBase} p99`,
          `${fmtNum(b.p99_us, 2)} us`,
          `<= ${fmtNum(rule.max_p99_us, 2)} us`,
          ok,
          isSmoke && b.p99_us > rule.max_p99_us ? "smoke mode" : ""
        );
      }
    }
  }

  // 3. Validate Peak RSS Ceilings (when provided)
  const memRules = baselines.memory || {};
  if (args.embeddedRssKb !== null && memRules.max_embedded_rss_mb !== undefined) {
    const rssMb = args.embeddedRssKb / 1024.0;
    addCheck(
      "Memory",
      "Embedded suite peak RSS",
      `${fmtNum(rssMb, 1)} MiB`,
      `<= ${fmtNum(memRules.max_embedded_rss_mb, 0)} MiB`,
      rssMb <= memRules.max_embedded_rss_mb
    );
  }
  if (args.e2eRssKb !== null && memRules.max_e2e_rss_mb !== undefined) {
    const rssMb = args.e2eRssKb / 1024.0;
    addCheck(
      "Memory",
      "E2E suite peak RSS",
      `${fmtNum(rssMb, 1)} MiB`,
      `<= ${fmtNum(memRules.max_e2e_rss_mb, 0)} MiB`,
      rssMb <= memRules.max_e2e_rss_mb
    );
  }

  const failed = checks.filter((c) => !c.passed);
  const lines = [
    "### Performance Qualification Gate Results",
    "",
    "| Suite | Check | Actual | Threshold | Status |",
    "| --- | --- | ---: | ---: | :---: |",
  ];
  for (const c of checks) {
    const badge = c.passed ? (c.note ? `PASS (${c.note})` : "PASS") : "FAIL";
    lines.push(`| ${c.suite} | ${c.label} | ${c.actualStr} | ${c.thresholdStr} | ${badge} |`);
  }
  lines.push("");
  const platformTag =
    baselines._applied_override ? `${activePlatform} (platform override applied)` : activePlatform;
  lines.push(
    failed.length === 0
      ? `**Qualification Gate: PASS** (${checks.length}/${checks.length} checks passed against \`${args.baselines}\` [platform=\`${platformTag}\`])`
      : `**Qualification Gate: FAIL** (${failed.length}/${checks.length} checks breached \`${args.baselines}\` [platform=\`${platformTag}\`])`
  );

  const md = lines.join("\n") + "\n";
  process.stdout.write(md);

  if (args.markdownOut) {
    fs.writeFileSync(args.markdownOut, md, "utf8");
  }

  if (failed.length > 0) {
    process.exit(1);
  }
}

function applyPlatformOverrides(raw, platform) {
  const merged = structuredClone(raw);
  const override = raw.platform_overrides && raw.platform_overrides[platform];
  if (!override) {
    merged._applied_override = false;
    return merged;
  }
  merged._applied_override = true;
  if (override.embedded && override.embedded.workloads) {
    merged.embedded = merged.embedded || { workloads: {} };
    merged.embedded.workloads = merged.embedded.workloads || {};
    for (const [id, patch] of Object.entries(override.embedded.workloads)) {
      merged.embedded.workloads[id] = { ...(merged.embedded.workloads[id] || {}), ...patch };
    }
  }
  if (override.e2e && override.e2e.benchmarks) {
    merged.e2e = merged.e2e || { benchmarks: {} };
    merged.e2e.benchmarks = merged.e2e.benchmarks || {};
    for (const [id, patch] of Object.entries(override.e2e.benchmarks)) {
      merged.e2e.benchmarks[id] = { ...(merged.e2e.benchmarks[id] || {}), ...patch };
    }
  }
  if (override.memory) {
    merged.memory = { ...(merged.memory || {}), ...override.memory };
  }
  return merged;
}

main();
