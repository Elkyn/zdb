#!/usr/bin/env node
/**
 * Zero-dependency ESM build script for @hemefox/sdk and sibling TypeScript packages (e.g. @hemefox/react).
 *
 * Behavior:
 * - Cleans `dist/` in the target package directory (default: current working directory).
 * - When `tsc` is installed and `tsconfig.build.json` is present, emits `.d.ts` (and `.js`
 *   when supported by the installed TypeScript version) and fails cleanly if declaration
 *   emission fails — preventing broken or missing `.d.ts` publishes.
 * - Flattens nested `dist/<pkg>/src/` layouts caused by cross-package monorepo imports when
 *   `--rewrite-sdk-imports` is enabled, and rewrites relative `../../typescript/src/...`
 *   specifiers to `@hemefox/sdk` / `@hemefox/sdk/*` in BOTH emitted `.js` and `.d.ts` files.
 * - Falls back to Node 22+'s built-in `module.stripTypeScriptTypes` to emit runnable ESM `.js`
 *   when `tsc` is unavailable (unless `--require-dts` is passed).
 */
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import * as nodeModule from "node:module";

const argv = process.argv.slice(2);
let pkgDir = process.cwd();
let rewriteSdkImports = false;
let requireDts = false;

for (let i = 0; i < argv.length; i++) {
  if ((argv[i] === "--dir" || argv[i] === "--pkg-dir") && i + 1 < argv.length) {
    pkgDir = path.resolve(argv[++i]);
  } else if (argv[i] === "--rewrite-sdk-imports") {
    rewriteSdkImports = true;
  } else if (argv[i] === "--require-dts") {
    requireDts = true;
  }
}

const srcDir = path.join(pkgDir, "src");
const distDir = path.join(pkgDir, "dist");
const tsconfigBuildPath = path.join(pkgDir, "tsconfig.build.json");

if (!fs.existsSync(srcDir)) {
  console.error(`[build] Source directory not found: ${srcDir}`);
  process.exit(1);
}

const SDK_SUBPATH_BY_FILE = new Map([
  ["client", "@hemefox/sdk"],
  ["types", "@hemefox/sdk/types"],
  ["wire", "@hemefox/sdk/wire"],
  ["builder", "@hemefox/sdk/builder"],
  ["node_napi", "@hemefox/sdk/node-napi"],
  ["offline/index", "@hemefox/sdk/offline"],
]);

function mapSdkSpecifier(spec) {
  const m = spec.match(/^(?:\.\.\/)+typescript\/src\/(.+?)(?:\.(?:ts|js|d\.ts))?$/);
  if (!m) return null;
  const key = m[1];
  return SDK_SUBPATH_BY_FILE.get(key) ?? null;
}

function walkFiles(dir, predicate, out = []) {
  if (!fs.existsSync(dir)) return out;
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
    const mapped = mapSdkSpecifier(spec);
    if (mapped) return mapped;
  }
  if ((spec.startsWith("./") || spec.startsWith("../")) && spec.endsWith(".ts") && !spec.endsWith(".d.ts")) {
    return `${spec.slice(0, -3)}.js`;
  }
  return spec;
}

function rewriteRelativeSpecifiers(code) {
  return code
    .replace(
      /(from\s*["'])(\.\.?\/[^"']+)(["'])/g,
      (_m, pre, spec, post) => `${pre}${rewriteSpecifier(spec)}${post}`,
    )
    .replace(
      /(\bimport\s*["'])(\.\.?\/[^"']+)(["'])/g,
      (_m, pre, spec, post) => `${pre}${rewriteSpecifier(spec)}${post}`,
    )
    .replace(
      /(\bimport\s*\(\s*["'])(\.\.?\/[^"']+)(["']\s*\))/g,
      (_m, pre, spec, post) => `${pre}${rewriteSpecifier(spec)}${post}`,
    );
}

function flattenNestedTscOutput(targetDistDir, pkgName) {
  const nestedSrc = path.join(targetDistDir, pkgName, "src");
  if (!fs.existsSync(nestedSrc)) return;
  const nestedFiles = walkFiles(nestedSrc, () => true);
  for (const file of nestedFiles) {
    const rel = path.relative(nestedSrc, file);
    const dest = path.join(targetDistDir, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(file, dest);
  }
  // Remove monorepo sibling output directories emitted by tsc (e.g., dist/react/, dist/typescript/)
  for (const entry of fs.readdirSync(targetDistDir, { withFileTypes: true })) {
    if (entry.isDirectory() && (entry.name === pkgName || entry.name === "typescript")) {
      fs.rmSync(path.join(targetDistDir, entry.name), { recursive: true, force: true });
    }
  }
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

function writeCompatTsconfig(buildConfigPath, outPath) {
  const buildCfg = JSON.parse(fs.readFileSync(buildConfigPath, "utf8"));
  let baseCfg = {};
  if (typeof buildCfg.extends === "string") {
    const basePath = path.resolve(path.dirname(buildConfigPath), buildCfg.extends);
    if (fs.existsSync(basePath)) {
      baseCfg = JSON.parse(fs.readFileSync(basePath, "utf8"));
    }
  }
  const mergedCompilerOptions = {
    ...(baseCfg.compilerOptions ?? {}),
    ...(buildCfg.compilerOptions ?? {}),
    noEmit: false,
    declaration: true,
    emitDeclarationOnly: true,
  };
  delete mergedCompilerOptions.erasableSyntaxOnly;
  delete mergedCompilerOptions.rewriteRelativeImportExtensions;

  const compatCfg = {
    ...baseCfg,
    ...buildCfg,
    compilerOptions: mergedCompilerOptions,
  };
  delete compatCfg.extends;
  fs.writeFileSync(outPath, `${JSON.stringify(compatCfg, null, 2)}\n`, "utf8");
}

function isUnsupportedNewerTsOptionError(diag) {
  return /TS5023|Unknown compiler option/i.test(diag) &&
    /(?:erasableSyntaxOnly|rewriteRelativeImportExtensions)/.test(diag);
}

// 1. Clean dist/
fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

const pkgBaseName = path.basename(pkgDir);
const srcTsFiles = walkFiles(srcDir, (f) => f.endsWith(".ts") && !f.endsWith(".d.ts"));
const expectedJsFiles = srcTsFiles.map((f) => path.join(distDir, path.relative(srcDir, f).replace(/\.ts$/, ".js")));
const expectedDtsFiles = srcTsFiles.map((f) => path.join(distDir, path.relative(srcDir, f).replace(/\.ts$/, ".d.ts")));

let jsEmittedByTsc = false;
let dtsCount = 0;

// 2. Run tsc when available and tsconfig.build.json exists
const tscCmd = findTscCommand();
if (!tscCmd && requireDts) {
  console.error(`[build] ${pkgBaseName}: --require-dts was specified, but \`tsc\` is not installed.`);
  process.exit(1);
}

if (tscCmd && fs.existsSync(tsconfigBuildPath)) {
  const res = spawnSync(tscCmd, ["-p", tsconfigBuildPath], {
    cwd: pkgDir,
    stdio: "pipe",
    encoding: "utf8",
  });

  if (res.status === 0) {
    if (rewriteSdkImports) {
      flattenNestedTscOutput(distDir, pkgBaseName);
    }
    if (expectedJsFiles.every((f) => fs.existsSync(f))) {
      jsEmittedByTsc = true;
    }
  } else {
    const firstDiag = `${res.stderr || ""}\n${res.stdout || ""}`.trim();
    if (!isUnsupportedNewerTsOptionError(firstDiag)) {
      console.error(`[build] ${pkgBaseName}: TypeScript declaration emission failed:\n${firstDiag}`);
      process.exit(1);
    }

    // Fallback for older TypeScript (<5.8 / <5.7) without erasableSyntaxOnly or
    // rewriteRelativeImportExtensions: emit declarations via a sanitized temporary tsconfig
    // while Node 22+ strips types for JS.
    fs.rmSync(distDir, { recursive: true, force: true });
    fs.mkdirSync(distDir, { recursive: true });
    const compatTsconfigPath = path.join(pkgDir, ".tsconfig.build.compat.json");
    let declRes;
    try {
      writeCompatTsconfig(tsconfigBuildPath, compatTsconfigPath);
      declRes = spawnSync(tscCmd, ["-p", compatTsconfigPath], {
        cwd: pkgDir,
        stdio: "pipe",
        encoding: "utf8",
      });
    } catch (err) {
      console.error(
        `[build] ${pkgBaseName}: TypeScript >= 5.8 is required for ${path.basename(tsconfigBuildPath)} ` +
          `(failed to build compatibility tsconfig: ${err instanceof Error ? err.message : String(err)}).\n${firstDiag}`,
      );
      process.exit(1);
    } finally {
      fs.rmSync(compatTsconfigPath, { force: true });
    }
    if (declRes.status !== 0) {
      const compatDiag = `${declRes.stderr || ""}\n${declRes.stdout || ""}`.trim();
      console.error(
        `[build] ${pkgBaseName}: TypeScript declaration emission failed (TypeScript >= 5.8 is recommended):\n${compatDiag || firstDiag}`,
      );
      process.exit(1);
    }
    if (rewriteSdkImports) {
      flattenNestedTscOutput(distDir, pkgBaseName);
    }
  }

  const missingDts = expectedDtsFiles.filter((f) => !fs.existsSync(f));
  if (missingDts.length > 0) {
    console.error(
      `[build] ${pkgBaseName}: tsc succeeded but expected declaration file(s) are missing:\n  ${missingDts.join("\n  ")}`,
    );
    process.exit(1);
  }

  if (rewriteSdkImports) {
    const emittedDts = walkFiles(distDir, (f) => f.endsWith(".d.ts"));
    for (const dtsFile of emittedDts) {
      const content = fs.readFileSync(dtsFile, "utf8");
      fs.writeFileSync(dtsFile, rewriteRelativeSpecifiers(content), "utf8");
    }
    if (jsEmittedByTsc) {
      for (const jsFile of expectedJsFiles) {
        const content = fs.readFileSync(jsFile, "utf8");
        fs.writeFileSync(jsFile, rewriteRelativeSpecifiers(content), "utf8");
      }
    }
  }

  dtsCount = walkFiles(distDir, (f) => f.endsWith(".d.ts")).length;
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

// 4. Post-emit sanity check: when rewriting SDK imports, forbid any leftover monorepo relative imports
if (rewriteSdkImports) {
  const emittedFiles = walkFiles(distDir, (f) => f.endsWith(".js") || f.endsWith(".d.ts"));
  for (const file of emittedFiles) {
    const text = fs.readFileSync(file, "utf8");
    if (text.includes("typescript/src/")) {
      console.error(`[build] ${pkgBaseName}: unrewritten monorepo import found in ${path.relative(pkgDir, file)}`);
      process.exit(1);
    }
  }
}

const jsCount = walkFiles(distDir, (f) => f.endsWith(".js")).length;
const modeLabel = jsEmittedByTsc ? "tsc" : "node:module stripTypeScriptTypes";
console.log(
  `[build] ${pkgBaseName}: emitted ${jsCount} .js file(s) and ${dtsCount} .d.ts file(s) into dist/ (${modeLabel})`,
);
