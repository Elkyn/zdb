// Validate counters independently of the benchmark's human-readable text.
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'

export function readSummary(log, prefix = '') {
  const start = '=== ' + prefix + 'JSON SUMMARY ==='
  const stop = '=== END ' + prefix + 'JSON SUMMARY ==='
  const chunks = log.split(start)
  assert.equal(chunks.length, 2, 'expected one ' + prefix + 'JSON summary')
  const [json, rest] = chunks[1].split(stop)
  assert.notEqual(rest, undefined, 'incomplete JSON summary')
  return JSON.parse(json)
}

function checkQuantiles(row, last = 'p999_us') {
  let previous = 0
  for (const column of ['p50_us', 'p95_us', 'p99_us', last]) {
    const value = row[column]
    assert(Number.isFinite(value) && previous <= value, 'invalid ' + column)
    previous = value
  }
}

const counters = ['setup_physical_bytes', 'measured_physical_bytes', 'measured_logical_bytes']

function checkVolume(row) {
  for (const column of counters) {
    assert(Number.isSafeInteger(row[column]) && row[column] >= 0, 'invalid ' + column)
  }
  assertRatio(row.write_amplification, row.measured_physical_bytes, row.measured_logical_bytes)
}

function checkTotals(total, parts) {
  checkVolume(total)
  for (const part of parts) {
    checkVolume(part)
    assert(part.measured_physical_bytes > 0 && part.measured_logical_bytes > 0)
  }
  for (const column of counters) {
    assert.equal(total[column], parts.reduce((sum, row) => sum + row[column], 0), column)
  }
}

function checkRows(rows, size) {
  const indexed = new Map()
  for (const row of rows) {
    assert(Number.isInteger(row.id) && row.id >= 1 && row.id <= size)
    assert(!indexed.has(row.id), 'duplicate workload ID')
    assert(Number.isSafeInteger(row.ops) && row.ops > 0)
    assert(Number.isFinite(row.ops_per_sec) && row.ops_per_sec > 0)
    checkQuantiles(row, size === 18 ? 'p999_us' : 'max_us')
    indexed.set(row.id, row)
  }
  assert(indexed.size > 0)
  return indexed
}

function assertRatio(actual, numerator, denominator) {
  if (denominator === 0) assert.equal(actual, null)
  else {
    assert(Number.isFinite(actual))
    assert(Math.abs(actual - numerator / denominator) <= 0.000051, 'inconsistent ratio')
  }
}

// One merge-free event per hot-path write and one per matching Class A
// path in the mixed workload. Counts are derived from the input schedule.
export function expectedDelivery(id, n, writes) {
  assert([7, 8].includes(id))
  assert(Number.isSafeInteger(n) && n > 0 && n <= 4096)
  assert(Number.isSafeInteger(writes) && writes > 0)
  if (id === 8) return { events: writes * (n - Math.ceil(n / 5)), view_deltas: 0 }
  const a = Math.floor(n / 2)
  return {
    events: pathEvents(a, writes),
    view_deltas: 2 * (n - a) * writes,
  }
}

function pathEvents(paths, writes) {
  return Math.floor(writes / 30) * paths + Math.floor(paths / 30) * (writes % 30) +
    Math.min(paths % 30, writes % 30)
}

function queueItems(id, n, writes) {
  if (id === 8) return writes * (n - Math.ceil(n / 5))
  const a = Math.floor(n / 2)
  let items = pathEvents(a, writes)
  for (const [i, k] of [10, 15, 20, 25, 30].entries()) {
    const count = Math.floor((n - a + 4 - i) / 5)
    // Direct retirement does not mark new entries delivered. Only paths
    // in the initial window can produce an exit. The 30-row view updates
    // in place. A complete pass through the 30 paths resets the ordering.
    const exits = k === 30 ? 0 : Math.floor(writes / 30) * k + Math.min(k, writes % 30)
    items += (writes + exits) * count
  }
  return items
}

export function checkRealtime(data, row, options = {}) {
  const { id, ops, realtime: counts } = row
  const n = id === 7 ? data.config.subscribers : data.config.fanout_subscribers
  assert(Number.isSafeInteger(n) && n > 0)
  assert(["smoke", "full"].includes(data.mode))
  assert.equal(ops, id === 7 ? (data.mode === "smoke" ? 40 : 150) : (data.mode === "smoke" ? 5 : 10))
  if (options.legacy) {
    assert.equal(row.durability_tier, id === 7 ? "realtime_engine_local" : "realtime_fanout_local")
    assert.equal(row.security_tier, "rls_outbound_filtered")
    assert.equal(counts, undefined)
    return 0
  }
  for (const key of ["active_subscriptions", "shared_views", "retired_items", "events",
    "view_deltas", "segment_syncs", "watermark_syncs"]) {
    assert(Number.isSafeInteger(counts?.[key]) && counts[key] >= 0, "invalid realtime counter " + key)
  }
  assert.equal(counts.active_subscriptions, n)
  assert(counts.watermark_syncs <= counts.segment_syncs)
  if (!data.wal_sync_durable_meta_per_commit) assert.equal(counts.watermark_syncs, 0)
  const authorized = row.security_tier === "member_rls_delivery"
  if (options.authorized != null) assert.equal(authorized, options.authorized)
  if (authorized) {
    assert.equal(row.durability_tier, "synchronous_wal")
    assert.equal(data.io_backend, "posix")
    assert(counts.segment_syncs >= ops)
    if (data.wal_sync_durable_meta_per_commit) assert(counts.watermark_syncs >= ops)
    assert.equal(counts.shared_views, id === 7 ? 1 : 0)
    assert.equal(counts.retired_items, 0)
    const expected = expectedDelivery(id, n, ops)
    assert.equal(counts.events, expected.events)
    assert.equal(counts.view_deltas, expected.view_deltas)
  } else {
    assert.equal(row.security_tier, "trusted_queue_retirement")
    assert.equal(row.durability_tier, "async_wal")
    assert.equal(counts.shared_views, id === 7 ? Math.min(5, Math.ceil(n / 2)) : 0)
    assert.equal(counts.events + counts.view_deltas, 0)
    assert.equal(counts.retired_items, queueItems(id, n, ops))
  }
  return counts.segment_syncs + counts.watermark_syncs
}

export function checkEmbedded(data, options = {}) {
  const {primary, fallback, failed} = data.file_barriers
  assert(Number.isSafeInteger(primary) && primary >= 0)
  assert(Number.isSafeInteger(fallback) && fallback >= 0)
  assert.equal(failed, 0)
  if (data.io_backend === 'sim') assert.equal(primary + fallback, 0)
  if (data.io_backend === 'posix' && data.workloads.some(w => [1, 2, 3, 10, 11, 12].includes(w.id))) {
    assert(primary + fallback > 0, 'no successful file barrier recorded')
  }
  const rows = checkRows(data.workloads, 18)
  let barriers = 0
  for (const id of [7, 8]) {
    if (rows.has(id)) barriers += checkRealtime(data, rows.get(id), options)
  }
  if (options.workload != null) assert.deepEqual([...rows.keys()], [options.workload])
  if (data.io_backend === "posix") assert(primary + fallback >= barriers, "missing realtime file barriers")
  const metrics = data.observability_metrics
  const mixed = rows.get(12)?.ops ?? 0
  const writes = 6 * Math.floor(mixed / 10) + Math.min(mixed % 10, 6)
  const samples = (rows.get(2)?.ops ?? 0) + (rows.get(3)?.ops ?? 0) + writes
  assert.equal(metrics.commit_latency_samples, samples)
  let lastLatency = 0
  for (const quantile of ['p50', 'p95', 'p99', 'p999']) {
    const latency = metrics['commit_latency_' + quantile]
    if (samples === 0) assert.equal(latency, null)
    else {
      assert(Number.isSafeInteger(latency) && latency >= lastLatency)
      lastLatency = latency
    }
  }
  if (rows.has(10)) {
    assert.equal(rows.get(10).durability_tier, 'async_apply_with_barriers')
    assert.equal(rows.get(10).ops, data.config.offline_mutations)
    assert.equal(metrics.w10_explicit_wal_syncs, 1)
    assert(Number.isSafeInteger(metrics.w10_automatic_wal_syncs) && metrics.w10_automatic_wal_syncs >= 0)
    assert(Number.isSafeInteger(metrics.w10_watermark_syncs) && metrics.w10_watermark_syncs >= 0)
    if (rows.get(10).ops === 1000) {
      // The archived, unversioned release report used unpacked MemTable nodes.
      // Each layout has one exact count for this 64 KiB, 50-task fixture.
      const automatic = options.legacy ? 8 : 7
      assert.equal(metrics.w10_automatic_wal_syncs, automatic)
      assert.equal(metrics.w10_watermark_syncs, data.wal_sync_durable_meta_per_commit ? automatic + 1 : 0)
    } else if (rows.get(10).ops > 1000) assert(metrics.w10_automatic_wal_syncs > 0)
    if (data.wal_sync_durable_meta_per_commit) {
      assert(metrics.w10_watermark_syncs > 0)
      assert(metrics.w10_watermark_syncs <= metrics.w10_automatic_wal_syncs + metrics.w10_explicit_wal_syncs)
    } else assert.equal(metrics.w10_watermark_syncs, 0)
  }
  if (rows.has(12)) {
    const keys = data.config.records > 2000 ? data.config.records : 100
    assert.equal(metrics.w12_working_set, keys)
  }
  if (rows.has(2)) {
    for (const point of data.index_sweep) checkQuantiles(point)
    checkTotals(rows.get(2), data.index_sweep)
    assert.deepEqual(data.index_sweep.map(p => p.index_count), [0, 5, 20, 30])
    assert.equal(data.index_sweep.reduce((sum, p) => sum + p.ops, 0), rows.get(2).ops)
  } else assert.equal(data.index_sweep.length, 0)
  const lookups = metrics.block_cache_hits + metrics.block_cache_misses
  assertRatio(metrics.cache_hit_ratio, metrics.block_cache_hits, lookups)
  if (rows.has(1)) assert(lookups > 0, 'W1 must exercise the block cache')
  else assert.equal(lookups, 0)
  const writers = [2, 3, 11, 12].filter(id => rows.has(id)).map(id => rows.get(id))
  checkTotals(metrics, writers)
  if (writers.length) assert(metrics.setup_physical_bytes > 0)
  for (const row of rows.values()) {
    if (!writers.includes(row)) assert(!('write_amplification' in row))
  }
  return rows.size
}

export function checkWorkloadLog(log, file, index, paired, full, options = {}) {
  const data = readSummary(log)
  assert.equal(typeof data.wal_sync_durable_meta_per_commit, 'boolean')
  if (paired) {
    assert.equal(data.io_backend, 'posix')
    assert.equal(data.wal_sync_durable_meta_per_commit, index === 1, file + ' embedded watermark mode')
  }
  const embedded = checkEmbedded(data, options)
  let clients = 0
  if (full || log.includes('=== E2E JSON SUMMARY ===')) {
    const network = readSummary(log, 'E2E ')
    clients = checkRows(network.e2e_benchmarks, 8).size
    if (paired) {
      assert.equal(network.auto_spawned, true, file + ' must use a managed server')
      assert.equal(network.managed_watermark_requested, index === 1, file + ' managed watermark mode')
    }
    if (network.auto_spawned) {
      assert.equal(network.managed_watermark_requested, data.wal_sync_durable_meta_per_commit)
    }
  }
  if (full) {
    assert.equal(embedded, 18)
    assert.equal(clients, 8)
  }
  return { embedded, clients }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const files = process.argv.slice(2)
  const paired = files[0] === '--both'
  const full = paired || files[0] === '--all'
  if (full) files.shift()
  if (paired) assert.equal(files.length, 2, 'supply inline.log followed by separate.log')
  else if (full) assert.equal(files.length, 1, 'use --both for a paired durability check')
  assert(files.length, 'usage: node check_workloads.mjs [--all] benchmark.log or --both inline.log separate.log')
  for (const [index, file] of files.entries()) {
    const { embedded, clients } = checkWorkloadLog(await readFile(file, 'utf8'), file, index, paired, full)
    console.log(file, 'passed', embedded, 'embedded and', clients, 'end-to-end workloads')
  }
}
