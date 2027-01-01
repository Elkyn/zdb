// Collect public disk properties only. Device paths, volume names and
// unique device identifiers do not belong in published results.
import {execFileSync} from "node:child_process";
import {platform} from "node:os";
import {resolve} from "node:path";

function read(cmd, args) {
  try {
    return execFileSync(cmd, args, {
      encoding: "utf8", timeout: 5000, env: {...process.env, LC_ALL: "C"},
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return "";
  }
}

export function storageInfo(dir = process.cwd()) {
  const target = resolve(dir);
  const declared = process.env.HEMEFOX_STORAGE_DESCRIPTION?.trim();
  const result = {observed_at: new Date().toISOString(), filesystem: "unknown", medium: "unknown"};
  if (platform() === "darwin") {
    const device = read("df", ["-P", target]).split("\n").at(-1).split(/\s+/)[0];
    if (/^\/dev\/disk[0-9s]+$/.test(device)) {
      const fields = Object.fromEntries(read("diskutil", ["info", device]).split("\n")
        .map(line => line.trim().split(/:\s+/, 2)));
      result.filesystem = fields["File System Personality"] || "unknown";
      result.medium = fields["Solid State"] === "Yes" ? "SSD" : "unknown";
      if (fields["Device Location"]) result.location = fields["Device Location"];
      if (fields.Protocol) result.protocol = fields.Protocol;
      const bytes = fields["Disk Size"]?.match(/\((\d+) Bytes\)/)?.[1];
      if (bytes) result.bytes = Number(bytes);
    }
  } else if (platform() === "linux") {
    result.filesystem = read("findmnt", ["-n", "-o", "FSTYPE", "--target", target]) || "unknown";
    const device = read("findmnt", ["-n", "-o", "SOURCE", "--target", target]);
    if (/^\/dev\/[\w/.-]+$/.test(device)) {
      const rotational = read("lsblk", ["-n", "-d", "-o", "ROTA", device]);
      if (rotational === "0") result.medium = "non-rotating block device";
      if (rotational === "1") result.medium = "rotating block device";
    }
  }
  if (declared) result.operator_description = declared;
  return result;
}
