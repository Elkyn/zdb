import { hasOwn, type AuthResp } from "../types.ts";
import type { OutboxEntry } from "./outbox.ts";

export const IDENTITY_META_KEY = "identity_binding_v1";

export interface OfflineIdentityBinding {
  endpoint: string;
  database: string;
  issuer: string;
  audience: string;
  tenantId: string;
  subject: string;
}

export type PartialOfflineIdentity = Partial<OfflineIdentityBinding>;

export interface QuarantinedOutboxBatch {
  previousIdentity: OfflineIdentityBinding | null;
  newIdentity: OfflineIdentityBinding | null;
  quarantinedAtMs: number;
  entries: OutboxEntry[];
}

export interface IdentityMismatchEvent {
  previousIdentity: OfflineIdentityBinding | null;
  newIdentity: OfflineIdentityBinding | null;
  quarantinedEntriesCount: number;
}

export function normalizeEndpoint(raw?: string): string {
  if (!raw) return "";
  const trimmed = raw.trim();
  if (!trimmed) return "";
  try {
    const u = new URL(trimmed);
    const proto = u.protocol.toLowerCase();
    const host = u.host.toLowerCase();
    const pathname = u.pathname.replace(/\/+$/, "");
    return `${proto}//${host}${pathname}`;
  } catch {
    return trimmed.replace(/\/+$/, "");
  }
}

export function normalizeIdentity(input?: PartialOfflineIdentity | null): OfflineIdentityBinding {
  return {
    endpoint: normalizeEndpoint(input?.endpoint),
    database: (input?.database ?? "").trim(),
    issuer: (input?.issuer ?? "").trim(),
    audience: (input?.audience ?? "").trim(),
    tenantId: (input?.tenantId ?? "").trim(),
    subject: (input?.subject ?? "").trim(),
  };
}

export function isIdentityBound(id: OfflineIdentityBinding | null | undefined): boolean {
  if (!id) return false;
  return (
    id.endpoint !== "" ||
    id.database !== "" ||
    id.issuer !== "" ||
    id.audience !== "" ||
    id.tenantId !== "" ||
    id.subject !== ""
  );
}

export function identitiesEqual(
  a: OfflineIdentityBinding | null | undefined,
  b: OfflineIdentityBinding | null | undefined,
): boolean {
  if (!a && !b) return true;
  if (!a || !b) return false;
  const na = normalizeIdentity(a);
  const nb = normalizeIdentity(b);
  return (
    na.endpoint === nb.endpoint &&
    na.database === nb.database &&
    na.issuer === nb.issuer &&
    na.audience === nb.audience &&
    na.tenantId === nb.tenantId &&
    na.subject === nb.subject
  );
}

/**
 * Returns true if any explicitly specified (non-empty) field on `candidate`
 * contradicts the corresponding field on `persisted`.
 */
export function identitiesConflict(
  persisted: OfflineIdentityBinding,
  candidate: OfflineIdentityBinding,
): boolean {
  const p = normalizeIdentity(persisted);
  const c = normalizeIdentity(candidate);
  if (c.endpoint !== "" && c.endpoint !== p.endpoint) return true;
  if (c.database !== "" && c.database !== p.database) return true;
  if (c.issuer !== "" && c.issuer !== p.issuer) return true;
  if (c.audience !== "" && c.audience !== p.audience) return true;
  if (c.tenantId !== "" && c.tenantId !== p.tenantId) return true;
  if (c.subject !== "" && c.subject !== p.subject) return true;
  return false;
}

function decodeBase64UrlToUtf8(seg: string): string | null {
  try {
    let b64 = seg.replace(/-/g, "+").replace(/_/g, "/");
    const pad = b64.length % 4;
    if (pad === 2) b64 += "==";
    else if (pad === 3) b64 += "=";
    else if (pad !== 0) return null;

    if (typeof Buffer !== "undefined") {
      return Buffer.from(b64, "base64").toString("utf8");
    }
    if (typeof atob === "function") {
      const bin = atob(b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    }
    return null;
  } catch {
    return null;
  }
}

export function decodeJwtIdentityClaims(token?: string): Pick<
  OfflineIdentityBinding,
  "issuer" | "audience" | "tenantId" | "subject"
> {
  const empty = { issuer: "", audience: "", tenantId: "", subject: "" };
  if (!token) return empty;
  const parts = token.trim().split(".");
  if (parts.length !== 3) return empty;
  const jsonStr = decodeBase64UrlToUtf8(parts[1]);
  if (!jsonStr) return empty;
  try {
    const parsed = JSON.parse(jsonStr) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return empty;
    const claims = parsed as Record<string, unknown>;

    const issuer = hasOwn(claims, "iss") && typeof claims.iss === "string" ? claims.iss.trim() : "";

    let audience = "";
    if (hasOwn(claims, "aud")) {
      if (typeof claims.aud === "string") {
        audience = claims.aud.trim();
      } else if (Array.isArray(claims.aud)) {
        audience = claims.aud
          .filter((v): v is string => typeof v === "string")
          .map((s) => s.trim())
          .filter(Boolean)
          .sort()
          .join(",");
      }
    }

    let tenantId = "";
    for (const k of ["tenant_id", "tenant", "org_id", "tid"]) {
      if (hasOwn(claims, k) && typeof claims[k] === "string" && (claims[k] as string).trim() !== "") {
        tenantId = (claims[k] as string).trim();
        break;
      }
    }

    const subject = hasOwn(claims, "sub") && typeof claims.sub === "string" ? claims.sub.trim() : "";
    return { issuer, audience, tenantId, subject };
  } catch {
    return empty;
  }
}

export function deriveIdentityFromAuth(
  base: PartialOfflineIdentity | undefined,
  token: string | undefined,
  authResp?: AuthResp | null,
): OfflineIdentityBinding {
  const claims = decodeJwtIdentityClaims(token);
  const authSubject = authResp && authResp.authenticated ? authResp.subject.trim() : "";
  return normalizeIdentity({
    endpoint: base?.endpoint ?? "",
    database: base?.database ?? "",
    issuer: base?.issuer || claims.issuer,
    audience: base?.audience || claims.audience,
    tenantId: base?.tenantId || claims.tenantId,
    subject: authSubject || base?.subject || claims.subject,
  });
}

export function canonicalIdentityKey(identity: PartialOfflineIdentity | null | undefined): string {
  if (!identity) return "";
  const n = normalizeIdentity(identity);
  if (!isIdentityBound(n)) return "";
  return JSON.stringify([n.endpoint, n.database, n.issuer, n.audience, n.tenantId, n.subject]);
}

export function identityNamespaceSuffix(identity: PartialOfflineIdentity): string {
  const n = normalizeIdentity(identity);
  const raw = JSON.stringify([n.endpoint, n.database, n.issuer, n.audience, n.tenantId, n.subject]);
  const bytes = new TextEncoder().encode(raw);
  let h1 = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  for (let i = 0; i < bytes.length; i++) {
    h1 = ((h1 ^ BigInt(bytes[i])) * prime) & mask;
  }
  return h1.toString(16).padStart(16, "0");
}
