#!/usr/bin/env node
/**
 * Hemefox performance Qualification & Regression Gate
 *
 * Parses structured JSON outputs from the embedded 18-workload benchmark suite and the
 * live-server E2E benchmark suite (accepting either raw `hemefox-bench --json` output with
 * `=== [E2E ]JSON SUMMARY ===` markers or pure extracted JSON files), validates every
 * metric against `bench/baselines.json`, prints a Markdown PASS/FAIL qualification table,
 * and exits with code 1 on any threshold breach or missing required measurement.
 */

import fs from "node:fs";
import path from "node:path";

function parseArgs(argv) {
  const args = {
    embedded: null,
    e2e: null,
    baselines: "bench/baselines.json",
    embeddedRssKb: null,
    embeddedRssRaw: null,
    embeddedRssProvided: false,
    e2eRssKb: null,
    e2eRssRaw: null,
    e2eRssProvided: false,
    requireRss: false,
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
    } else if (a === "--embedded-rss-kb") {
      args.embeddedRssProvided = true;
      const raw = i + 1 < argv.length ? argv[++i] : "";
      args.embeddedRssRaw = raw;
      args.embeddedRssKb = parsePositiveNumber(raw);
    } else if (a.startsWith("--embedded-rss-kb=")) {
      args.embeddedRssProvided = true;
      const raw = a.slice("--embedded-rss-kb=".length);
      args.embeddedRssRaw = raw;
      args.embeddedRssKb = parsePositiveNumber(raw);
    } else if (a === "--e2e-rss-kb") {
      args.e2eRssProvided = true;
      const raw = i + 1 < argv.length ? argv[++i] : "";
      args.e2eRssRaw = raw;
      args.e2eRssKb = parsePositiveNumber(raw);
    } else if (a.startsWith("--e2e-rss-kb=")) {
      args.e2eRssProvided = true;
      const raw = a.slice("--e2e-rss-kb=".length);
      args.e2eRssRaw = raw;
      args.e2eRssKb = parsePositiveNumber(raw);
    } else if (a === "--require-rss") {
      args.requireRss = true;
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
          "[--baselines bench/baselines.json] [--platform <auto|linux|darwin>] " +
          "[--embedded-rss-kb <kb>] [--e2e-rss-kb <kb>] [--require-rss] " +
          "[--markdown-out <path>] [--smoke]"
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  return args;
}

function parsePositiveNumber(raw) {
  if (raw === null || raw === undefined) return null;
  const trimmed = String(raw).trim();
  if (trimmed === "" || trimmed.toLowerCase() === "n/a") return null;
  const n = Number(trimmed);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function isFiniteNumber(v) {
  return typeof v === "number" && Number.isFinite(v);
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

  // 1. Validate Embedded 18-workload Suite
  if (args.embedded) {
    const emb = loadBenchJson(args.embedded, "=== JSON SUMMARY ===", "=== END JSON SUMMARY ===");
    const isSmoke = args.smoke || emb.mode === "smoke";
    const byId = new Map();
    if (Array.isArray(emb.workloads)) {
      for (const w of emb.workloads) {
        if (w && w.id !== undefined) {
          byId.set(String(w.id), w);
        }
      }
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
        const hasVal = isFiniteNumber(w.ops_per_sec);
        const ok = hasVal && (isSmoke ? true : w.ops_per_sec >= rule.min_ops_per_sec);
        addCheck(
          "Embedded",
          `${labelBase} throughput`,
          hasVal ? `${fmtNum(w.ops_per_sec, 1)} ops/s` : "MISSING",
          `>= ${fmtNum(rule.min_ops_per_sec, 0)} ops/s`,
          ok,
          !hasVal ? "metric missing from JSON" : isSmoke && w.ops_per_sec < rule.min_ops_per_sec ? "smoke mode" : ""
        );
      }

      if (rule.max_p99_us !== undefined) {
        const hasVal = isFiniteNumber(w.p99_us);
        const ok = hasVal && (isSmoke ? true : w.p99_us <= rule.max_p99_us);
        addCheck(
          "Embedded",
          `${labelBase} p99`,
          hasVal ? `${fmtNum(w.p99_us, 2)} us` : "MISSING",
          `<= ${fmtNum(rule.max_p99_us, 2)} us`,
          ok,
          !hasVal ? "metric missing from JSON" : isSmoke && w.p99_us > rule.max_p99_us ? "smoke mode" : ""
        );
      }

      if (rule.max_records_scanned_per_result !== undefined) {
        const obsVal =
          emb.observability_metrics && isFiniteNumber(emb.observability_metrics.records_scanned_per_result)
            ? emb.observability_metrics.records_scanned_per_result
            : null;
        const scannedPerRes =
          extractNumberFromDetail(w.detail, /records_scanned_per_result=([0-9.]+)/) ?? obsVal;
        const ok = scannedPerRes !== null && scannedPerRes <= rule.max_records_scanned_per_result;
        addCheck(
          "Embedded",
          `${labelBase} scan/result`,
          scannedPerRes !== null ? fmtNum(scannedPerRes, 3) : "MISSING",
          `<= ${fmtNum(rule.max_records_scanned_per_result, 2)}`,
          ok,
          scannedPerRes === null ? "metric missing from JSON" : ""
        );
      }

      if (rule.min_compact_steps !== undefined) {
        const steps = isFiniteNumber(w.compact_steps)
          ? w.compact_steps
          : extractNumberFromDetail(w.detail, /compact_steps=(\d+)/);
        const ok = steps !== null && steps >= rule.min_compact_steps;
        addCheck(
          "Embedded",
          `${labelBase} compact_steps`,
          steps !== null ? String(steps) : "MISSING",
          `>= ${rule.min_compact_steps}`,
          ok,
          steps === null ? "metric missing from JSON" : ""
        );
      }

      if (rule.require_bytes_reclaimed) {
        let reclaimed = isFiniteNumber(w.reclaimed_bytes)
          ? w.reclaimed_bytes
          : extractNumberFromDetail(w.detail, /reclaimed_bytes=(-?\d+)/);
        if (reclaimed === null) {
          const before = isFiniteNumber(w.storage_before_bytes)
            ? w.storage_before_bytes
            : extractNumberFromDetail(w.detail, /storage_before_bytes=(\d+)/);
          const after = isFiniteNumber(w.storage_after_bytes)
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
          ok,
          reclaimed === null ? "metric missing from JSON" : ""
        );
      }

      if (rule.min_compactions !== undefined) {
        const compactions = isFiniteNumber(w.compactions)
          ? w.compactions
          : extractNumberFromDetail(w.detail, /compactions=(\d+)/);
        const ok =
          compactions !== null &&
          (isSmoke ? compactions >= 1 : compactions >= rule.min_compactions);
        addCheck(
          "Embedded",
          `${labelBase} compactions`,
          compactions !== null ? String(compactions) : "MISSING",
          `>= ${rule.min_compactions}`,
          ok,
          compactions === null
            ? "metric missing from JSON"
            : isSmoke && compactions < rule.min_compactions && compactions >= 1
              ? "smoke mode"
              : ""
        );
      }

      if (rule.max_stalls !== undefined) {
        const stalls = isFiniteNumber(w.stalls)
          ? w.stalls
          : extractNumberFromDetail(w.detail, /stalls=(\d+)/);
        const ok = stalls !== null && stalls <= rule.max_stalls;
        addCheck(
          "Embedded",
          `${labelBase} stalls`,
          stalls !== null ? String(stalls) : "MISSING",
          `<= ${rule.max_stalls}`,
          ok,
          stalls === null ? "metric missing from JSON" : ""
        );
      }

      if (rule.min_gc_sweeps !== undefined) {
        const gcSweeps = isFiniteNumber(w.gc_sweeps)
          ? w.gc_sweeps
          : extractNumberFromDetail(w.detail, /gc_sweeps=(\d+)/);
        const ok =
          gcSweeps !== null &&
          (isSmoke ? gcSweeps >= 1 : gcSweeps >= rule.min_gc_sweeps);
        addCheck(
          "Embedded",
          `${labelBase} gc_sweeps`,
          gcSweeps !== null ? String(gcSweeps) : "MISSING",
          `>= ${rule.min_gc_sweeps}`,
          ok,
          gcSweeps === null
            ? "metric missing from JSON"
            : isSmoke && gcSweeps < rule.min_gc_sweeps && gcSweeps >= 1
              ? "smoke mode"
              : ""
        );
      }

      if (rule.max_p99_ratio !== undefined) {
        const ratio = isFiniteNumber(w.p99_ratio)
          ? w.p99_ratio
          : extractNumberFromDetail(w.detail, /ratio=([0-9.]+)x/);
        const ok = ratio !== null && ratio <= rule.max_p99_ratio;
        addCheck(
          "Embedded",
          `${labelBase} p99 h2/h1 ratio`,
          ratio !== null ? `${fmtNum(ratio, 2)}x` : "MISSING",
          `<= ${fmtNum(rule.max_p99_ratio, 2)}x`,
          ok,
          ratio === null ? "metric missing from JSON" : ""
        );
      }

      if (rule.max_recorder_mem_bytes !== undefined) {
        const recMem = isFiniteNumber(w.recorder_mem_bytes)
          ? w.recorder_mem_bytes
          : extractNumberFromDetail(w.detail, /recorder_mem_bytes=(\d+)/);
        const ok = recMem !== null && recMem <= rule.max_recorder_mem_bytes;
        addCheck(
          "Embedded",
          `${labelBase} recorder_mem_bytes`,
          recMem !== null ? `${fmtNum(recMem, 0)} B` : "MISSING",
          `<= ${fmtNum(rule.max_recorder_mem_bytes, 0)} B`,
          ok,
          recMem === null ? "metric missing from JSON" : ""
        );
      }
    }
  }

  // 2. Validate Live-Server E2E Suite (E1-E8)
  if (args.e2e) {
    const e2e = loadBenchJson(args.e2e, "=== E2E JSON SUMMARY ===", "=== END E2E JSON SUMMARY ===");
    const isSmoke = args.smoke || e2e.mode === "smoke";
    const byId = new Map();
    if (Array.isArray(e2e.e2e_benchmarks)) {
      for (const b of e2e.e2e_benchmarks) {
        if (b && b.id !== undefined) {
          byId.set(String(b.id), b);
        }
      }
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
        const hasVal = isFiniteNumber(b.ops_per_sec);
        const ok = hasVal && (isSmoke ? true : b.ops_per_sec >= rule.min_ops_per_sec);
        addCheck(
          "E2E",
          `${labelBase} throughput`,
          hasVal ? `${fmtNum(b.ops_per_sec, 1)} ops/s` : "MISSING",
          `>= ${fmtNum(rule.min_ops_per_sec, 0)} ops/s`,
          ok,
          !hasVal ? "metric missing from JSON" : isSmoke && b.ops_per_sec < rule.min_ops_per_sec ? "smoke mode" : ""
        );
      }

      if (rule.max_p99_us !== undefined) {
        const hasVal = isFiniteNumber(b.p99_us);
        const ok = hasVal && (isSmoke ? true : b.p99_us <= rule.max_p99_us);
        addCheck(
          "E2E",
          `${labelBase} p99`,
          hasVal ? `${fmtNum(b.p99_us, 2)} us` : "MISSING",
          `<= ${fmtNum(rule.max_p99_us, 2)} us`,
          ok,
          !hasVal ? "metric missing from JSON" : isSmoke && b.p99_us > rule.max_p99_us ? "smoke mode" : ""
        );
      }

      if (rule.max_post_ack_skew_p99_us !== undefined) {
        const skew = extractNumberFromDetail(b.detail, /post_ack_skew_p99_us=([0-9.]+)/);
        const hasVal = isFiniteNumber(skew);
        const ok = hasVal && (isSmoke ? true : skew <= rule.max_post_ack_skew_p99_us);
        addCheck(
          "E2E",
          `${labelBase} post-ack skew p99`,
          hasVal ? `${fmtNum(skew, 2)} us` : "MISSING",
          `<= ${fmtNum(rule.max_post_ack_skew_p99_us, 2)} us`,
          ok,
          !hasVal ? "post_ack_skew_p99_us missing from detail" : isSmoke && skew > rule.max_post_ack_skew_p99_us ? "smoke mode" : ""
        );
      }
    }
  }

  // 3. Validate Peak RSS Ceilings (fail-closed when --require-rss or flag provided)
  const memRules = baselines.memory || {};
  const checkEmbeddedRss = (args.requireRss && Boolean(args.embedded)) || args.embeddedRssProvided;
  if (checkEmbeddedRss) {
    const maxMb = memRules.max_embedded_rss_mb;
    if (!isFiniteNumber(maxMb) || maxMb <= 0) {
      addCheck(
        "Memory",
        "Embedded suite peak RSS",
        "n/a",
        "configured threshold",
        false,
        "missing max_embedded_rss_mb in baselines"
      );
    } else if (args.embeddedRssKb === null) {
      const actualLabel = args.embeddedRssProvided
        ? `UNAVAILABLE (${args.embeddedRssRaw === "" ? "empty" : args.embeddedRssRaw})`
        : "MISSING";
      addCheck(
        "Memory",
        "Embedded suite peak RSS",
        actualLabel,
        `<= ${fmtNum(maxMb, 0)} MiB`,
        false,
        "missing / unavailable RSS measurement"
      );
    } else {
      const rssMb = args.embeddedRssKb / 1024.0;
      addCheck(
        "Memory",
        "Embedded suite peak RSS",
        `${fmtNum(rssMb, 1)} MiB`,
        `<= ${fmtNum(maxMb, 0)} MiB`,
        rssMb <= maxMb
      );
    }
  }

  const checkE2eRss = (args.requireRss && Boolean(args.e2e)) || args.e2eRssProvided;
  if (checkE2eRss) {
    const maxMb = memRules.max_e2e_rss_mb;
    if (!isFiniteNumber(maxMb) || maxMb <= 0) {
      addCheck(
        "Memory",
        "E2E suite peak RSS",
        "n/a",
        "configured threshold",
        false,
        "missing max_e2e_rss_mb in baselines"
      );
    } else if (args.e2eRssKb === null) {
      const actualLabel = args.e2eRssProvided
        ? `UNAVAILABLE (${args.e2eRssRaw === "" ? "empty" : args.e2eRssRaw})`
        : "MISSING";
      addCheck(
        "Memory",
        "E2E suite peak RSS",
        actualLabel,
        `<= ${fmtNum(maxMb, 0)} MiB`,
        false,
        "missing / unavailable RSS measurement"
      );
    } else {
      const rssMb = args.e2eRssKb / 1024.0;
      addCheck(
        "Memory",
        "E2E suite peak RSS",
        `${fmtNum(rssMb, 1)} MiB`,
        `<= ${fmtNum(maxMb, 0)} MiB`,
        rssMb <= maxMb
      );
    }
  }

  const failed = checks.filter((c) => !c.passed);
  const lines = [
    "### Performance Qualification Gate Results",
    "",
    "| Suite | Check | Actual | Threshold | Status |",
    "| --- | --- | ---: | ---: | :---: |",
  ];
  for (const c of checks) {
    const badge = c.passed
      ? c.note
        ? `PASS (${c.note})`
        : "PASS"
      : c.note
        ? `FAIL (${c.note})`
        : "FAIL";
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
