#!/usr/bin/env node
// Existing checkout scripts can still call this entry point.
for (const name of ["URL", "TOKEN", "SERVER_BIN", "JWT_ISSUER", "JWT_AUDIENCE", "JWT_HS256_SECRET"]) {
  const key = "ZDB_" + name;
  if (process.env[key] !== undefined) process.env["HEMEFOX_" + name] ??= process.env[key];
}
if (process.argv[2] === "dev-token") {
  process.env.HEMEFOX_JWT_ISSUER ??= "https://auth.zdb.local/";
  process.env.HEMEFOX_JWT_AUDIENCE ??= "zdb-api";
  process.env.HEMEFOX_JWT_HS256_SECRET ??= "zdb-local-dev-jwt-secret-change-in-prod-32b";
}
if (["plan", "apply"].includes(process.argv[2]) && !process.argv.slice(3).some(s => /^(?:-f|--file)(?:=|$)/.test(s))) {
  process.argv.push("-f", "zdb.json");
}
if (process.argv[2] === "dev" && !process.argv.slice(3).some(s => /^--data-dir(?:=|$)/.test(s))) {
  process.argv.push("--data-dir", "./zdb_data");
}
await import("./hemefoxctl.mjs");
