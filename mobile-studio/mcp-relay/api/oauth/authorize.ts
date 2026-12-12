import type { VercelRequest, VercelResponse } from "@vercel/node";
import { baseUrl, CODE_TTL, OAUTH_SCOPE, parseForm, randomToken, setOAuthRecord, validateOwnerKey, allowedRedirect, pkceS256, getOAuthClient } from "../../lib/oauth";

function esc(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function fail(res: VercelResponse, message: string): void {
  res.status(400).setHeader("Content-Type", "text/html; charset=utf-8").send(`<!doctype html><meta name="viewport" content="width=device-width"><title>Mobile Studio authorization</title><body style="font:16px system-ui;background:#111827;color:#f9fafb;padding:28px"><h2>Authorization failed</h2><p>${esc(message)}</p></body>`);
}
export default async function handler(req: VercelRequest, res: VercelResponse): Promise<void> {
  if (req.method !== "GET" && req.method !== "POST") { res.setHeader("Allow", "GET, POST"); res.status(405).end(); return; }
  const q = req.method === "GET" ? req.query as Record<string,string> : parseForm(req);
  const redirectUri = String(q.redirect_uri || "");
  const state = String(q.state || "");
  const id = String(q.client_id || "");
  const responseType = String(q.response_type || "");
  const scope = String(q.scope || OAUTH_SCOPE);
  const challenge = String(q.code_challenge || "");
  const challengeMethod = String(q.code_challenge_method || "");
  const registeredClient = await getOAuthClient(id);
  if (!registeredClient || (registeredClient.redirect_uris.length > 0 && !registeredClient.redirect_uris.includes(redirectUri))) return fail(res, "OAuth client is not registered or redirect_uri is not allowed.");
  if (responseType !== "code" || !allowedRedirect(redirectUri) || !state || state.length > 1024) return fail(res, "Invalid OAuth authorization request.");
  if (scope.split(/\s+/).some(s => s !== OAUTH_SCOPE)) return fail(res, "Unsupported OAuth scope.");
  if (registeredClient.token_endpoint_auth_method === "none" && !challenge) return fail(res, "PKCE S256 is required for public OAuth clients.");
  if (challenge && (challengeMethod !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(challenge))) return fail(res, "Only S256 PKCE challenges are supported.");
  if (req.method === "GET") {
    const hidden = (k: string, v: string) => `<input type="hidden" name="${k}" value="${esc(v)}">`;
    res.status(200).setHeader("Content-Type", "text/html; charset=utf-8").setHeader("Cache-Control", "no-store").send(`<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect Gemini to Mobile Studio</title></head><body style="margin:0;background:#10131b;color:#f4f5f7;font:16px system-ui"><main style="max-width:440px;margin:8vh auto;padding:28px;background:#1b202b;border:1px solid #343b4b;border-radius:18px"><h2>Connect Gemini to Mobile Studio</h2><p>Enter the Connect Code shown in Mobile Studio. This grants Gemini access to the tools on this device.</p><form method="post">${hidden("client_id",id)}${hidden("redirect_uri",redirectUri)}${hidden("state",state)}${hidden("response_type",responseType)}${hidden("scope",scope)}${hidden("code_challenge",challenge)}${hidden("code_challenge_method",challengeMethod)}<label for="code">Mobile Studio Connect Code</label><input id="code" name="connect_code" required autocomplete="off" style="box-sizing:border-box;width:100%;margin:10px 0 18px;padding:14px;background:#0e1118;color:white;border:1px solid #4b5563;border-radius:10px"><label style="display:flex;gap:10px;align-items:flex-start"><input type="checkbox" name="approve" value="yes" required><span>I authorize Gemini to discover and run Mobile Studio MCP tools on this device.</span></label><button style="margin-top:22px;padding:13px 20px;background:#2563eb;color:white;border:0;border-radius:10px;font-weight:600">Authorize Gemini</button></form><p style="color:#9ca3af;font-size:12px">Never enter your Connect Code on a page you do not trust. You can revoke access by rotating your Mobile Studio Connect Code.</p></main></body></html>`);
    return;
  }
  if (q.approve !== "yes") return fail(res, "You must approve access to continue.");
  const tunnelKey = await validateOwnerKey(String(q.connect_code || ""));
  if (!tunnelKey) return fail(res, "Connect Code is invalid or Mobile Studio is offline. Turn MCP on and try again.");
  const code = randomToken(32);
  await setOAuthRecord(`code:${code}`, { tunnelKey, clientId: id, redirectUri, challenge, challengeMethod, scope }, CODE_TTL);
  const target = new URL(redirectUri);
  target.searchParams.set("code", code);
  target.searchParams.set("state", state);
  res.status(302).setHeader("Cache-Control", "no-store").setHeader("Location", target.toString()).end();
}
