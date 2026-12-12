import type { VercelRequest, VercelResponse } from "@vercel/node";
import { randomBytes, timingSafeEqual, createHash } from "node:crypto";
import { consumeOAuthRecord, deleteOAuthRecord, getOAuthRecord, getTunnel, setOAuthRecord, validateKey } from "./store";

export const ACCESS_TTL = 3600;
export const REFRESH_TTL = 60 * 60 * 24 * 180;
export const CODE_TTL = 300;
export const CLIENT_TTL = 60 * 60 * 24 * 365;
export const OAUTH_SCOPE = "mcp:tools";
// OAuth metadata is served via explicit rewrites in vercel.json.

export function baseUrl(req: VercelRequest): string {
  const proto = (Array.isArray(req.headers["x-forwarded-proto"]) ? req.headers["x-forwarded-proto"][0] : req.headers["x-forwarded-proto"]) || "https";
  const host = (Array.isArray(req.headers["x-forwarded-host"]) ? req.headers["x-forwarded-host"][0] : req.headers["x-forwarded-host"]) || req.headers.host || "";
  return `${proto}://${host}`;
}

export function clientId(): string { return process.env.MOBILE_STUDIO_OAUTH_CLIENT_ID || ""; }
export function clientSecret(): string { return process.env.MOBILE_STUDIO_OAUTH_CLIENT_SECRET || ""; }
export function secureEqual(a: string, b: string): boolean {
  const aa = Buffer.from(a); const bb = Buffer.from(b);
  return aa.length === bb.length && timingSafeEqual(aa, bb);
}
export function randomToken(bytes = 32): string { return randomBytes(bytes).toString("base64url"); }
export function pkceS256(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}
export function parseForm(req: VercelRequest): Record<string, string> {
  if (typeof req.body === "string") return Object.fromEntries(new URLSearchParams(req.body));
  if (req.body && typeof req.body === "object") return req.body as Record<string, string>;
  return {};
}
export function sendOAuthError(res: VercelResponse, status: number, error: string, description?: string): void {
  res.status(status).setHeader("Cache-Control", "no-store").json({ error, ...(description ? { error_description: description } : {}) });
}
export type OAuthClient = { client_id: string; client_secret: string; redirect_uris: string[]; token_endpoint_auth_method: string; client_name?: string };
export async function getOAuthClient(id: string): Promise<OAuthClient | null> {
  if (id && id === clientId() && clientSecret()) {
    return { client_id: id, client_secret: clientSecret(), redirect_uris: [], token_endpoint_auth_method: "client_secret_post" };
  }
  return id ? getOAuthRecord<OAuthClient>(`client:${id}`) : null;
}
export async function authenticateClient(req: VercelRequest, body: Record<string, string>): Promise<boolean> {
  const auth = req.headers.authorization || "";
  let id = body.client_id || "";
  let secret = body.client_secret || "";
  if (auth.startsWith("Basic ")) {
    try {
      const decoded = Buffer.from(auth.slice(6), "base64").toString("utf8");
      const split = decoded.indexOf(":");
      if (split < 0) return false;
      id = decodeURIComponent(decoded.slice(0, split));
      secret = decodeURIComponent(decoded.slice(split + 1));
    } catch { return false; }
  }
  const client = await getOAuthClient(id);
  if (!client) return false;
  if (client.token_endpoint_auth_method === "none") return Boolean(body.client_id === id && !auth);
  return Boolean(client.client_secret && secret && secureEqual(secret, client.client_secret));
}
export function allowedRedirect(uri: string): boolean {
  try {
    const u = new URL(uri);
    if (u.protocol !== "https:" || u.username || u.password) return false;
    return /^oauth-redirect(?:-sandbox|-test)?\.googleusercontent\.com$/.test(u.hostname) &&
      (/^\/r\//.test(u.pathname) || /^\/a\//.test(u.pathname));
  } catch { return false; }
}
export async function issueAccessToken(tunnelKey: string, client: string): Promise<string> {
  const token = randomToken(40);
  await setOAuthRecord(`access:${token}`, { tunnelKey, clientId: client }, ACCESS_TTL);
  return token;
}
export async function resolveAccessToken(token: string): Promise<{ tunnelKey: string; clientId: string } | null> {
  if (!token || token.length > 256) return null;
  const record = await getOAuthRecord<{ tunnelKey: string; clientId: string }>(`access:${token}`);
  if (!record || !validateKey(record.tunnelKey).ok || !(await getOAuthClient(record.clientId))) return null;
  return record;
}
export async function validateOwnerKey(raw: string): Promise<string | null> {
  const check = validateKey(raw);
  if (!check.ok) return null;
  const tunnel = await getTunnel(check.key);
  return tunnel ? check.key : null;
}
export { consumeOAuthRecord, deleteOAuthRecord, getOAuthRecord, getTunnel, setOAuthRecord };
