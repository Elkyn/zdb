#!/usr/bin/env node
/**
 * Zero-dependency ESM build script for @zdb/sdk and sibling TypeScript packages (e.g. @zdb/react).
 *
 * Behavior:
 * - Cleans `dist/` in the target package directory (default: current working directory).
 * - When `tsc` is installed and `tsconfig.build.json` is present, attempts to emit `.d.ts`
 *   (and `.js` if supported by the installed TypeScript version).
 * - Emits clean runnable ESM `.js` into `dist/` using Node 22+'s built-in
 *   `module.stripTypeScriptTypes` whenever `tsc` is unavailable or did not emit `.js`,
 *   rewriting relative `.ts` import/export specifiers to `.js`.
 */
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import * as nodeModule from "node:module";

const argv = process.argv.slice(2);
let pkgDir = process.cwd();
let rewriteSdkImports = false;

for (let i = 0; i < argv.length; i++) {
  if (argv[i] === "--dir" && i + 1 < argv.length) {
    pkgDir = path.resolve(argv[++i]);
  } else if (argv[i] === "--rewrite-sdk-imports") {
    rewriteSdkImports = true;
  }
}

const srcDir = path.join(pkgDir, "src");
const distDir = path.join(pkgDir, "dist");
const tsconfigBuildPath = path.join(pkgDir, "tsconfig.build.json");

if (!fs.existsSync(srcDir)) {
  console.error(`[build] Source directory not found: ${srcDir}`);
  process.exit(1);
}

const SDK_SPECIFIER_MAP = new Map([
  ["../../typescript/src/client.ts", "@zdb/sdk"],
  ["../../typescript/src/types.ts", "@zdb/sdk/types"],
  ["../../typescript/src/wire.ts", "@zdb/sdk/wire"],
  ["../../typescript/src/builder.ts", "@zdb/sdk/builder"],
  ["../../typescript/src/node_napi.ts", "@zdb/sdk/node"],
  ["../../typescript/src/offline/index.ts", "@zdb/sdk/offline"],
  ["../../typescript/src/client.js", "@zdb/sdk"],
  ["../../typescript/src/types.js", "@zdb/sdk/types"],
  ["../../typescript/src/wire.js", "@zdb/sdk/wire"],
  ["../../typescript/src/builder.js", "@zdb/sdk/builder"],
  ["../../typescript/src/node_napi.js", "@zdb/sdk/node"],
  ["../../typescript/src/offline/index.js", "@zdb/sdk/offline"],
]);

function walkFiles(dir, predicate, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, predicate, out);
    } else if (entry.isFile() && predicate(full)) {
      out.push(full);
    }
  }
  return out;
}

function rewriteSpecifier(spec) {
  if (rewriteSdkImports) {
    const mapped = SDK_SPECIFIER_MAP.get(spec);
    if (mapped) return mapped;
  }
  if ((spec.startsWith("./") || spec.startsWith("../")) && spec.endsWith(".ts")) {
    return `${spec.slice(0, -3)}.js`;
  }
  return spec;
}

function rewriteRelativeSpecifiers(code) {
  return code
    .replace(
      /(from\s*["'])(\.\.?\/[^"']+?\.(?:ts|js))(["'])/g,
      (_m, pre, spec, post) => `${pre}${rewriteSpecifier(spec)}${post}`,
    )
    .replace(
      /(\bimport\s*["'])(\.\.?\/[^"']+?\.(?:ts|js))(["'])/g,
      (_m, pre, spec, post) => `${pre}${rewriteSpecifier(spec)}${post}`,
    )
    .replace(
      /(\bimport\s*\(\s*["'])(\.\.?\/[^"']+?\.(?:ts|js))(["']\s*\))/g,
      (_m, pre, spec, post) => `${pre}${rewriteSpecifier(spec)}${post}`,
    );
}

function findTscCommand() {
  const localTsc = path.join(pkgDir, "node_modules", ".bin", process.platform === "win32" ? "tsc.cmd" : "tsc");
  if (fs.existsSync(localTsc)) {
    return localTsc;
  }
  const probe = spawnSync("tsc", ["--version"], { stdio: "pipe", encoding: "utf8" });
  if (probe.status === 0) {
    return "tsc";
  }
  return null;
}

// 1. Clean dist/
fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

const srcTsFiles = walkFiles(srcDir, (f) => f.endsWith(".ts") && !f.endsWith(".d.ts"));
const expectedJsFiles = srcTsFiles.map((f) => path.join(distDir, path.relative(srcDir, f).replace(/\.ts$/, ".js")));

let jsEmittedByTsc = false;
let dtsCount = 0;

// 2. Try tsc when available and tsconfig.build.json exists
const tscCmd = findTscCommand();
if (tscCmd && fs.existsSync(tsconfigBuildPath)) {
  const res = spawnSync(tscCmd, ["-p", tsconfigBuildPath], {
    cwd: pkgDir,
    stdio: "pipe",
    encoding: "utf8",
  });
  if (res.status === 0 && expectedJsFiles.every((f) => fs.existsSync(f))) {
    jsEmittedByTsc = true;
    if (rewriteSdkImports) {
      for (const jsFile of expectedJsFiles) {
        const content = fs.readFileSync(jsFile, "utf8");
        fs.writeFileSync(jsFile, rewriteRelativeSpecifiers(content), "utf8");
      }
    }
    dtsCount = walkFiles(distDir, (f) => f.endsWith(".d.ts")).length;
  } else {
    // Fallback: attempt declaration-only emission while Node strips types for JS
    fs.rmSync(distDir, { recursive: true, force: true });
    fs.mkdirSync(distDir, { recursive: true });
    const declRes = spawnSync(tscCmd, ["-p", tsconfigBuildPath, "--emitDeclarationOnly"], {
      cwd: pkgDir,
      stdio: "pipe",
      encoding: "utf8",
    });
    if (declRes.status === 0) {
      dtsCount = walkFiles(distDir, (f) => f.endsWith(".d.ts")).length;
    }
  }
}

// 3. Emit JS via Node 22+ module.stripTypeScriptTypes if tsc did not emit JS
if (!jsEmittedByTsc) {
  if (typeof nodeModule.stripTypeScriptTypes !== "function") {
    console.error(
      "[build] Neither `tsc` nor Node 22+ `module.stripTypeScriptTypes` is available to emit JS.",
    );
    process.exit(1);
  }
  for (const srcFile of srcTsFiles) {
    const rel = path.relative(srcDir, srcFile);
    const outFile = path.join(distDir, rel.replace(/\.ts$/, ".js"));
    fs.mkdirSync(path.dirname(outFile), { recursive: true });
    const source = fs.readFileSync(srcFile, "utf8");
    const stripped = nodeModule.stripTypeScriptTypes(source, { mode: "strip" });
    const rewritten = rewriteRelativeSpecifiers(stripped);
    fs.writeFileSync(outFile, rewritten, "utf8");
  }
}

const jsCount = walkFiles(distDir, (f) => f.endsWith(".js")).length;
const modeLabel = jsEmittedByTsc ? "tsc" : "node:module stripTypeScriptTypes";
console.log(
  `[build] ${path.basename(pkgDir)}: emitted ${jsCount} .js file(s) and ${dtsCount} .d.ts file(s) into dist/ (${modeLabel})`,
);
